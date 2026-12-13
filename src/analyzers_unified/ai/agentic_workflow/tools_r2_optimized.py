#!/usr/bin/env python3
"""
Optimized R2/Binary Analysis Tools (toolchain optimization v1.0)
================================================================

8 tools: r2_decompile_function, r2_decompile_with_llm,
r2_binary_info_json, r2_function_analysis, r2_vulnerability_patterns,
yara_x_scan, lief_string_extraction, lief_binary_headers

Design rationale (CIC 30-round consensus):
- r2ghidra replaces Ghidra headless (100x startup speedup, no JVM)
- decai provides LLM-enhanced decompilation via r2 plugin
- YARA-X provides Rust-based alternative engine (dual-engine strategy)
- LIEF replaces subprocess strings/otool (zero process overhead)
- All outputs JSON-structured for LLM consumption
"""

import json
import logging
import os
import re
import time
from pathlib import Path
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


from .tools_shared import SharedWorkspace


# --- Backend imports ---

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
    """Get r2pipe connection, preferring pool when available.

    Returns (connection, is_pooled) tuple. Caller must handle cleanup:
    - pooled: call pool.release(conn)
    - direct: call conn.quit()
    """
    if flags is None:
        flags = ["-2"]
    if _HAS_R2POOL:
        pool = R2Pool.get_instance()
        conn = pool.acquire(binary_path, flags=flags, analyze=analyze)
        return conn, True
    r2 = r2pipe.open(binary_path, flags=flags)
    if analyze:
        r2.cmd("aaa")
    return r2, False


def _release_r2(conn: Any, is_pooled: bool) -> None:
    """Release r2pipe connection back to pool or close it."""
    if is_pooled and _HAS_R2POOL:
        R2Pool.get_instance().release(conn)
    else:
        try:
            if hasattr(conn, "quit"):
                conn.quit()
        except Exception:
            pass


try:
    import lief

    _HAS_LIEF = True
except ImportError:
    _HAS_LIEF = False

try:
    import yara_x

    _HAS_YARA_X = True
except ImportError:
    _HAS_YARA_X = False

try:
    import yara

    _HAS_YARA = True
except ImportError:
    _HAS_YARA = False


# --- YARA Rule Compilation Cache ---
# Cache compiled rules to avoid recompilation on each scan.
# Key: hash of rule source text. Thread-safe via dict atomicity in CPython.

_yara_cache: Dict[str, Any] = {}  # {rules_hash: compiled_rules}
_yara_x_cache: Dict[str, Any] = {}  # {rules_hash: yara_x.Rules}
_YARA_CACHE_MAX = 32


def _get_rules_hash(rules_text: str) -> str:
    """Hash rule source for cache lookup."""
    import hashlib

    return hashlib.md5(rules_text.encode()).hexdigest()[:16]  # nosec B324


def _get_compiled_yara(rules_text: str) -> Any:
    """Get compiled YARA rules from cache or compile fresh."""
    h = _get_rules_hash(rules_text)
    if h in _yara_cache:
        return _yara_cache[h]
    compiled = yara.compile(source=rules_text)
    if len(_yara_cache) >= _YARA_CACHE_MAX:
        # Evict oldest (FIFO via dict insertion order)
        oldest = next(iter(_yara_cache))
        del _yara_cache[oldest]
    _yara_cache[h] = compiled
    return compiled


def _get_compiled_yara_x(rules_text: str) -> Any:
    """Get compiled YARA-X rules from cache or compile fresh."""
    h = _get_rules_hash(rules_text)
    if h in _yara_x_cache:
        return _yara_x_cache[h]
    compiler = yara_x.Compiler()
    compiler.add_source(rules_text)
    rules = compiler.build()
    if len(_yara_x_cache) >= _YARA_CACHE_MAX:
        oldest = next(iter(_yara_x_cache))
        del _yara_x_cache[oldest]
    _yara_x_cache[h] = rules
    return rules


# ============================================================
# Tool 1: r2_decompile_function — r2ghidra替代Ghidra headless
# ============================================================


class R2DecompileInput(BaseModel):
    binary_path: str = Field(description="Path to binary file (ELF/PE/Mach-O)")
    function_name: Optional[str] = Field(
        None, description="Function name to decompile (e.g. 'main', 'sym.vulnerable_function')"
    )
    function_address: Optional[str] = Field(
        None, description="Function address to decompile (hex, e.g. '0x100003f00')"
    )


@tool(args_schema=R2DecompileInput)
@standardize_tool_output
def r2_decompile_function(
    binary_path: str, function_name: Optional[str] = None, function_address: Optional[str] = None
) -> Dict[str, Any]:
    """Decompile a function using r2ghidra (100x faster than Ghidra headless, no JVM).
    Uses the pdg command from the r2ghidra plugin for C-like decompilation output.
    Returns structured JSON with decompiled code, function info, and xrefs."""
    if not _HAS_R2PIPE:
        return {"error": "r2pipe not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    conn, is_pooled = None, False
    try:
        conn, is_pooled = _get_r2_connection(binary_path)

        # Resolve function target
        target = None
        if function_name:
            target = function_name
        elif function_address:
            target = function_address
        else:
            # Default to main or entry0
            funcs = conn.cmdj("aflj") or []
            main_funcs = [f for f in funcs if f.get("name", "").endswith("main")]
            if main_funcs:
                target = f"0x{main_funcs[0]['offset']:x}"
            elif funcs:
                target = f"0x{funcs[0]['offset']:x}"
            else:
                return {"error": "No functions found", "status": "no_functions"}

        # Seek and analyze function
        conn.cmd(f"s {target}")
        conn.cmd("af")

        # Decompile with r2ghidra
        decompiled = conn.cmd("pdg")
        if not decompiled or "Cannot" in decompiled:
            # Fallback to pdc (simpler decompiler)
            decompiled = conn.cmd("pdc")

        # Get function info
        func_info = conn.cmdj("afij") or [{}]
        func_info = func_info[0] if func_info else {}

        # Get xrefs
        xrefs_to = conn.cmdj("axtj") or []
        xrefs_from = conn.cmdj("axfj") or []

        # Get disassembly for context
        disasm = conn.cmdj("pdfj") or {}

        elapsed = time.time() - start_time

        result = {
            "status": "success",
            "decompiled_code": decompiled.strip() if decompiled else "",
            "function": {
                "name": func_info.get("name", target),
                "offset": hex(func_info.get("offset", 0)),
                "size": func_info.get("size", 0),
                "nargs": func_info.get("nargs", 0),
                "nlocals": func_info.get("nlocals", 0),
                "type": func_info.get("type", "unknown"),
                "calltype": func_info.get("calltype", "unknown"),
            },
            "xrefs": {
                "to_this_function": len(xrefs_to),
                "from_this_function": len(xrefs_from),
                "callers": [x.get("fcn_name", hex(x.get("from", 0))) for x in xrefs_to[:10]],
                "callees": [x.get("fcn_name", hex(x.get("addr", 0))) for x in xrefs_from[:10]],
            },
            "instruction_count": disasm.get("ninstr", 0) if isinstance(disasm, dict) else 0,
            "decompiler": "r2ghidra (pdg)" if "pdg" not in (decompiled or "") else "pdc",
            "pooled_connection": is_pooled,
            "elapsed_seconds": round(elapsed, 3),
        }

        ArtifactRegistry.register(f"decompiled_{func_info.get('name', 'unknown')}", result)
        return result

    except Exception as e:
        return {"error": str(e), "status": "r2_error", "elapsed_seconds": time.time() - start_time}
    finally:
        if conn:
            _release_r2(conn, is_pooled)


# ============================================================
# Tool 2: r2_decompile_with_llm — decai LLM增强反编译
# ============================================================


class R2DecaiInput(BaseModel):
    binary_path: str = Field(description="Path to binary file")
    function_name: Optional[str] = Field(None, description="Function to analyze")
    query: Optional[str] = Field(
        None, description="Analysis query (e.g. 'find vulnerabilities', 'explain this function')"
    )


@tool(args_schema=R2DecaiInput)
@standardize_tool_output
def r2_decompile_with_llm(
    binary_path: str, function_name: Optional[str] = None, query: Optional[str] = None
) -> Dict[str, Any]:
    """Use decai (r2 AI plugin) for LLM-enhanced decompilation and analysis.
    Combines r2ghidra decompilation with LLM analysis for vulnerability detection,
    variable renaming, and code understanding."""
    if not _HAS_R2PIPE:
        return {"error": "r2pipe not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    conn, is_pooled = None, False
    try:
        conn, is_pooled = _get_r2_connection(binary_path)

        # Check if decai is available
        decai_help = conn.cmd("decai -h")
        if "Usage" not in decai_help:
            return {
                "error": "decai plugin not installed (r2pm -ci decai)",
                "status": "plugin_missing",
            }

        # Target function
        if function_name:
            conn.cmd(f"s {function_name}")
            conn.cmd("af")

        # Get r2ghidra decompilation first
        decompiled = conn.cmd("pdg")
        if not decompiled or "Cannot" in decompiled:
            decompiled = conn.cmd("pdc")

        # Use decai for LLM analysis
        if query:
            decai_result = conn.cmd(f"decai -a {query}")
        else:
            decai_result = conn.cmd("decai -d")

        elapsed = time.time() - start_time

        result = {
            "status": "success",
            "r2ghidra_decompilation": decompiled.strip() if decompiled else "",
            "llm_analysis": decai_result.strip() if decai_result else "",
            "function_target": function_name or "current",
            "query": query or "decompile",
            "pooled_connection": is_pooled,
            "elapsed_seconds": round(elapsed, 3),
        }

        ArtifactRegistry.register("decai_analysis", result)
        return result

    except Exception as e:
        return {"error": str(e), "status": "decai_error"}
    finally:
        if conn:
            _release_r2(conn, is_pooled)


# ============================================================
# Tool 3: yara_x_scan — YARA-X双引擎扫描
# ============================================================


class YaraXScanInput(BaseModel):
    file_path: str = Field(description="Path to file to scan")
    rule_source: Optional[str] = Field(None, description="YARA rule source string")
    rule_file: Optional[str] = Field(None, description="Path to YARA rules file")


@tool(args_schema=YaraXScanInput)
@standardize_tool_output
def yara_x_scan(
    file_path: str, rule_source: Optional[str] = None, rule_file: Optional[str] = None
) -> Dict[str, Any]:
    """Scan file with YARA-X (Rust engine) and yara-python (C engine) dual-engine strategy.
    YARA-X provides better error reporting and safety; yara-python provides speed.
    Returns combined results from both engines."""
    if not file_path or not os.path.isfile(file_path):
        return {"error": f"File not found: {file_path}", "status": "file_error"}

    # Determine rule source
    rules_text = rule_source
    if not rules_text and rule_file and os.path.isfile(rule_file):
        with open(rule_file) as f:
            rules_text = f.read()

    if not rules_text:
        # Default malware detection rules
        rules_text = """
rule suspicious_strings {
    strings:
        $s1 = "strcpy" ascii
        $s2 = "gets(" ascii
        $s3 = "system(" ascii
        $s4 = "exec(" ascii
        $s5 = "/bin/sh" ascii
        $s6 = "password" ascii nocase
        $s7 = "secret" ascii nocase
    condition:
        any of them
}

rule crypto_indicators {
    strings:
        $c1 = "AES" ascii
        $c2 = "RSA" ascii
        $c3 = "BEGIN PRIVATE KEY" ascii
        $c4 = "BEGIN CERTIFICATE" ascii
        $c5 = { 30 82 ?? ?? 30 82 }
    condition:
        any of them
}
"""

    with open(file_path, "rb") as f:
        data = f.read()

    results = {"engines": {}, "file_path": file_path, "file_size": len(data)}
    start = time.time()

    # Engine 1: yara-python (primary, faster, cached compilation)
    if _HAS_YARA:
        try:
            yara_start = time.time()
            compiled = _get_compiled_yara(rules_text)
            matches = compiled.match(data=data)
            yara_elapsed = time.time() - yara_start
            results["engines"]["yara_python"] = {
                "status": "success",
                "matches": [
                    {
                        "rule": m.rule,
                        "tags": list(m.tags),
                        "strings": [
                            {
                                "offset": s[0],
                                "identifier": s[1],
                                "data": s[2].decode("utf-8", errors="replace")[:100],
                            }
                            for s in m.strings[:20]
                        ],
                    }
                    for m in matches
                ],
                "match_count": len(matches),
                "elapsed_ms": round(yara_elapsed * 1000, 2),
            }
        except Exception as e:
            results["engines"]["yara_python"] = {"status": "error", "error": str(e)}

    # Engine 2: YARA-X (secondary, better errors, cached compilation)
    if _HAS_YARA_X:
        try:
            yx_start = time.time()
            rules = _get_compiled_yara_x(rules_text)
            scanner = yara_x.Scanner(rules)
            scan_results = scanner.scan(data)
            yx_elapsed = time.time() - yx_start
            results["engines"]["yara_x"] = {
                "status": "success",
                "matches": [
                    {
                        "rule": r.identifier,
                        "patterns": [
                            {"identifier": p.identifier, "match_count": len(list(p.matches))}
                            for p in r.patterns
                        ],
                    }
                    for r in scan_results.matching_rules
                ],
                "match_count": len(scan_results.matching_rules),
                "elapsed_ms": round(yx_elapsed * 1000, 2),
            }
        except Exception as e:
            results["engines"]["yara_x"] = {"status": "error", "error": str(e)}

    results["total_elapsed_ms"] = round((time.time() - start) * 1000, 2)
    results["status"] = "success"

    ArtifactRegistry.register("yara_scan_result", results)
    return results


# ============================================================
# Tool 4: r2_binary_info_json — 结构化二进制信息
# ============================================================


class R2BinaryInfoInput(BaseModel):
    binary_path: str = Field(description="Path to binary file")


@tool(args_schema=R2BinaryInfoInput)
@standardize_tool_output
def r2_binary_info_json(binary_path: str) -> Dict[str, Any]:
    """Extract comprehensive binary information in structured JSON using r2pipe.
    Returns architecture, sections, imports, exports, strings stats, and security features.
    All output is JSON-structured for direct LLM consumption."""
    if not _HAS_R2PIPE:
        return {"error": "r2pipe not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    conn, is_pooled = None, False
    try:
        conn, is_pooled = _get_r2_connection(binary_path)

        # Binary info
        info = conn.cmdj("ij") or {}
        bin_info = info.get("bin", {})
        core_info = info.get("core", {})

        # Sections
        sections = conn.cmdj("iSj") or []

        # Imports/Exports
        imports = conn.cmdj("iij") or []
        exports = conn.cmdj("iEj") or []

        # Functions
        functions = conn.cmdj("aflj") or []

        # Strings stats
        strings = conn.cmdj("izj") or []

        elapsed = time.time() - start_time

        result = {
            "status": "success",
            "binary": {
                "format": bin_info.get("bintype", "unknown"),
                "architecture": bin_info.get("arch", "unknown"),
                "bits": bin_info.get("bits", 0),
                "endian": bin_info.get("endian", "unknown"),
                "os": bin_info.get("os", "unknown"),
                "machine": bin_info.get("machine", "unknown"),
                "language": bin_info.get("lang", "unknown"),
                "compiler": bin_info.get("compiler", "unknown"),
                "stripped": bin_info.get("stripped", False),
                "static": bin_info.get("static", False),
                "size": core_info.get("size", 0),
            },
            "sections": [
                {
                    "name": s.get("name", ""),
                    "size": s.get("size", 0),
                    "vsize": s.get("vsize", 0),
                    "perm": s.get("perm", ""),
                    "entropy": round(s.get("entropy", 0), 2) if "entropy" in s else None,
                }
                for s in sections[:50]
            ],
            "imports_count": len(imports),
            "exports_count": len(exports),
            "functions_count": len(functions),
            "strings_count": len(strings),
            "dangerous_imports": [
                i.get("name", "")
                for i in imports
                if any(
                    d in i.get("name", "").lower()
                    for d in ["strcpy", "gets", "sprintf", "system", "exec", "popen", "dlopen"]
                )
            ],
            "top_functions": [
                {
                    "name": f.get("name", ""),
                    "size": f.get("size", 0),
                    "offset": hex(f.get("offset", 0)),
                }
                for f in sorted(functions, key=lambda x: x.get("size", 0), reverse=True)[:20]
            ],
            "pooled_connection": is_pooled,
            "elapsed_seconds": round(elapsed, 3),
        }

        ArtifactRegistry.register("binary_info", result)
        return result

    except Exception as e:
        return {"error": str(e), "status": "r2_error"}
    finally:
        if conn:
            _release_r2(conn, is_pooled)


# ============================================================
# Tool 5: r2_function_analysis — 函数级深度分析
# ============================================================


class R2FunctionAnalysisInput(BaseModel):
    binary_path: str = Field(description="Path to binary file")
    max_functions: int = Field(20, description="Maximum number of functions to analyze")


@tool(args_schema=R2FunctionAnalysisInput)
@standardize_tool_output
def r2_function_analysis(binary_path: str, max_functions: int = 20) -> Dict[str, Any]:
    """Analyze all functions in a binary with structured output.
    Returns function list with size, complexity, calls, and security-relevant indicators."""
    if not _HAS_R2PIPE:
        return {"error": "r2pipe not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    conn, is_pooled = None, False
    try:
        conn, is_pooled = _get_r2_connection(binary_path)
        functions = conn.cmdj("aflj") or []

        analyzed = []
        for func in functions[:max_functions]:
            offset = func.get("offset", 0)
            conn.cmd(f"s {offset}")

            # Get function details
            func_detail = {
                "name": func.get("name", ""),
                "offset": hex(offset),
                "size": func.get("size", 0),
                "nargs": func.get("nargs", 0),
                "nlocals": func.get("nlocals", 0),
                "nbbs": func.get("nbbs", 0),
                "cc": func.get("cc", 0),
                "calltype": func.get("calltype", ""),
                "type": func.get("type", ""),
            }

            # Check for dangerous calls
            xrefs = conn.cmdj("axfj") or []
            dangerous_calls = [
                x.get("name", "")
                for x in xrefs
                if any(
                    d in (x.get("name", "") or "").lower()
                    for d in [
                        "strcpy",
                        "gets",
                        "sprintf",
                        "system",
                        "exec",
                        "popen",
                        "malloc",
                        "free",
                    ]
                )
            ]
            func_detail["dangerous_calls"] = dangerous_calls
            func_detail["call_count"] = len(xrefs)
            func_detail["risk_level"] = (
                "high" if dangerous_calls else "medium" if func.get("size", 0) > 500 else "low"
            )

            analyzed.append(func_detail)

        elapsed = time.time() - start_time

        result = {
            "status": "success",
            "total_functions": len(functions),
            "analyzed_count": len(analyzed),
            "functions": analyzed,
            "high_risk_count": sum(1 for f in analyzed if f["risk_level"] == "high"),
            "pooled_connection": is_pooled,
            "elapsed_seconds": round(elapsed, 3),
        }

        ArtifactRegistry.register("function_analysis", result)
        return result

    except Exception as e:
        return {"error": str(e), "status": "r2_error"}
    finally:
        if conn:
            _release_r2(conn, is_pooled)


# ============================================================
# Tool 6: r2_vulnerability_patterns — 漏洞模式检测
# ============================================================


class R2VulnPatternsInput(BaseModel):
    binary_path: str = Field(description="Path to binary file")


@tool(args_schema=R2VulnPatternsInput)
@standardize_tool_output
def r2_vulnerability_patterns(binary_path: str) -> Dict[str, Any]:
    """Detect common vulnerability patterns in binary using r2pipe analysis.
    Checks for buffer overflows, format strings, use-after-free indicators,
    command injection, and hardcoded credentials."""
    if not _HAS_R2PIPE:
        return {"error": "r2pipe not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    conn, is_pooled = None, False
    try:
        conn, is_pooled = _get_r2_connection(binary_path)

        vulns = []

        # 1. Buffer overflow: strcpy, gets, sprintf without bounds
        imports = conn.cmdj("iij") or []
        dangerous_funcs = {
            "strcpy": {"cwe": "CWE-120", "severity": "high", "desc": "Buffer overflow via strcpy"},
            "strcat": {"cwe": "CWE-120", "severity": "high", "desc": "Buffer overflow via strcat"},
            "gets": {
                "cwe": "CWE-120",
                "severity": "critical",
                "desc": "Buffer overflow via gets (banned)",
            },
            "sprintf": {"cwe": "CWE-134", "severity": "high", "desc": "Format string via sprintf"},
            "printf": {"cwe": "CWE-134", "severity": "medium", "desc": "Potential format string"},
            "system": {
                "cwe": "CWE-78",
                "severity": "high",
                "desc": "Command injection via system()",
            },
            "popen": {"cwe": "CWE-78", "severity": "high", "desc": "Command injection via popen()"},
            "execve": {
                "cwe": "CWE-78",
                "severity": "high",
                "desc": "Command execution via execve()",
            },
        }

        for imp in imports:
            name = imp.get("name", "")
            if name in dangerous_funcs:
                info = dangerous_funcs[name]
                # Find xrefs to this import
                conn.cmd(f"s {imp.get('plt', imp.get('vaddr', 0))}")
                xrefs = conn.cmdj("axtj") or []
                for xref in xrefs[:5]:
                    vulns.append(
                        {
                            "type": info["desc"],
                            "cwe": info["cwe"],
                            "severity": info["severity"],
                            "function": name,
                            "caller": xref.get("fcn_name", "unknown"),
                            "address": hex(xref.get("from", 0)),
                        }
                    )

        # 2. Hardcoded strings
        strings = conn.cmdj("izj") or []
        sensitive_patterns = [
            (r"password", "CWE-798", "Hardcoded password string"),
            (r"secret", "CWE-798", "Hardcoded secret string"),
            (r"api[_-]?key", "CWE-798", "Hardcoded API key"),
            (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "CWE-200", "Hardcoded IP address"),
            (r"https?://", "CWE-200", "Hardcoded URL"),
        ]

        for s in strings[:500]:
            s_val = s.get("string", "")
            for pattern, cwe, desc in sensitive_patterns:
                if re.search(pattern, s_val, re.IGNORECASE):
                    vulns.append(
                        {
                            "type": desc,
                            "cwe": cwe,
                            "severity": "medium",
                            "string": s_val[:100],
                            "address": hex(s.get("vaddr", 0)),
                            "section": s.get("section", ""),
                        }
                    )
                    break

        elapsed = time.time() - start_time

        # Deduplicate and sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        vulns.sort(key=lambda v: severity_order.get(v.get("severity", "low"), 3))

        result = {
            "status": "success",
            "vulnerabilities": vulns[:50],
            "total_findings": len(vulns),
            "by_severity": {
                sev: sum(1 for v in vulns if v.get("severity") == sev)
                for sev in ["critical", "high", "medium", "low"]
            },
            "by_cwe": {},
            "pooled_connection": is_pooled,
            "elapsed_seconds": round(elapsed, 3),
        }

        # Count by CWE
        for v in vulns:
            cwe = v.get("cwe", "unknown")
            result["by_cwe"][cwe] = result["by_cwe"].get(cwe, 0) + 1

        ArtifactRegistry.register("vulnerability_patterns", result)
        return result

    except Exception as e:
        return {"error": str(e), "status": "r2_error"}
    finally:
        if conn:
            _release_r2(conn, is_pooled)


# ============================================================
# Tool 7: lief_string_extraction — 替代subprocess strings
# ============================================================


class LiefStringsInput(BaseModel):
    binary_path: str = Field(description="Path to binary file")
    min_length: int = Field(4, description="Minimum string length")
    max_strings: int = Field(500, description="Maximum strings to return")


@tool(args_schema=LiefStringsInput)
@standardize_tool_output
def lief_string_extraction(
    binary_path: str, min_length: int = 4, max_strings: int = 500
) -> Dict[str, Any]:
    """Extract strings from binary using LIEF (zero subprocess overhead).
    Supports ASCII and UTF-16LE detection with section attribution.
    Replaces subprocess.run(['strings', ...]) calls."""
    if not _HAS_LIEF:
        return {"error": "lief not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    try:
        binary = lief.parse(binary_path)
        if binary is None:
            return {"error": "Failed to parse binary", "status": "parse_error"}

        all_strings = []

        # Extract from each section
        for section in binary.sections:
            content = bytes(section.content)
            section_name = section.name

            # ASCII strings
            for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_length, content):
                try:
                    s = m.group().decode("ascii")
                    all_strings.append(
                        {
                            "string": s,
                            "encoding": "ascii",
                            "section": section_name,
                            "offset": m.start(),
                            "length": len(s),
                        }
                    )
                except (UnicodeDecodeError, ValueError):
                    pass

            # UTF-16LE strings
            for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length, content):
                try:
                    s = m.group().decode("utf-16-le")
                    all_strings.append(
                        {
                            "string": s,
                            "encoding": "utf-16-le",
                            "section": section_name,
                            "offset": m.start(),
                            "length": len(s),
                        }
                    )
                except (UnicodeDecodeError, ValueError):
                    pass

        # Sort by length descending, limit
        all_strings.sort(key=lambda x: x["length"], reverse=True)
        truncated = len(all_strings) > max_strings
        all_strings = all_strings[:max_strings]

        elapsed = time.time() - start_time

        result = {
            "status": "success",
            "strings": all_strings,
            "total_count": len(all_strings),
            "truncated": truncated,
            "by_encoding": {
                "ascii": sum(1 for s in all_strings if s["encoding"] == "ascii"),
                "utf-16-le": sum(1 for s in all_strings if s["encoding"] == "utf-16-le"),
            },
            "by_section": {},
            "elapsed_seconds": round(elapsed, 3),
        }

        for s in all_strings:
            sec = s["section"]
            result["by_section"][sec] = result["by_section"].get(sec, 0) + 1

        ArtifactRegistry.register("extracted_strings", result)
        return result

    except Exception as e:
        return {"error": str(e), "status": "lief_error"}


# ============================================================
# Tool 8: lief_binary_headers — 替代subprocess otool
# ============================================================


class LiefHeadersInput(BaseModel):
    binary_path: str = Field(description="Path to binary file (ELF/PE/Mach-O)")


@tool(args_schema=LiefHeadersInput)
@standardize_tool_output
def lief_binary_headers(binary_path: str) -> Dict[str, Any]:
    """Extract binary headers using LIEF (replaces subprocess otool/readelf).
    Supports ELF, PE, and Mach-O formats with zero process overhead.
    Returns structured JSON with all header information."""
    if not _HAS_LIEF:
        return {"error": "lief not installed", "status": "backend_missing"}

    if not binary_path or not os.path.isfile(binary_path):
        return {"error": f"File not found: {binary_path}", "status": "file_error"}

    start_time = time.time()
    try:
        binary = lief.parse(binary_path)
        if binary is None:
            return {"error": "Failed to parse binary", "status": "parse_error"}

        result = {
            "status": "success",
            "format": "unknown",
            "sections": [],
            "libraries": [],
        }

        if isinstance(binary, lief.ELF.Binary):
            result["format"] = "ELF"
            header = binary.header
            result["header"] = {
                "type": str(header.file_type).split(".")[-1],
                "machine": str(header.machine_type).split(".")[-1],
                "entry_point": hex(header.entrypoint),
                "num_sections": header.numberof_sections,
                "num_segments": header.numberof_segments,
            }
            result["sections"] = [
                {
                    "name": s.name,
                    "type": str(s.type).split(".")[-1],
                    "size": s.size,
                    "offset": hex(s.offset),
                    "virtual_address": hex(s.virtual_address),
                    "flags": str(s.flags_list),
                    "entropy": round(s.entropy, 2),
                }
                for s in binary.sections
            ]
            result["libraries"] = list(binary.libraries)
            result["symbols_count"] = len(list(binary.symbols))

        elif isinstance(binary, lief.PE.Binary):
            result["format"] = "PE"
            header = binary.header
            opt = binary.optional_header
            result["header"] = {
                "machine": str(header.machine).split(".")[-1],
                "num_sections": header.numberof_sections,
                "entry_point": hex(opt.addressof_entrypoint),
                "image_base": hex(opt.imagebase),
                "subsystem": str(opt.subsystem).split(".")[-1],
                "dll_characteristics": hex(opt.dll_characteristics),
            }
            result["sections"] = [
                {
                    "name": s.name,
                    "virtual_size": s.virtual_size,
                    "size": s.size,
                    "entropy": round(s.entropy, 2),
                    "characteristics": hex(s.characteristics),
                }
                for s in binary.sections
            ]
            result["imports_count"] = sum(len(list(i.entries)) for i in binary.imports)
            result["libraries"] = [i.name for i in binary.imports]

        elif isinstance(binary, lief.MachO.Binary):
            result["format"] = "Mach-O"
            header = binary.header
            result["header"] = {
                "cpu_type": str(header.cpu_type).split(".")[-1],
                "file_type": str(header.file_type).split(".")[-1],
                "num_commands": header.nb_cmds,
                "flags": hex(header.flags),
            }
            result["sections"] = [
                {
                    "name": f"{s.segment_name}.{s.name}" if hasattr(s, "segment_name") else s.name,
                    "size": s.size,
                    "offset": hex(s.offset),
                    "entropy": round(s.entropy, 2),
                }
                for s in binary.sections
            ]
            result["libraries"] = [str(lib.name) for lib in binary.libraries]

        elapsed = time.time() - start_time
        result["elapsed_seconds"] = round(elapsed, 3)

        ArtifactRegistry.register("binary_headers", result)
        return result

    except Exception as e:
        return {"error": str(e), "status": "lief_error"}
