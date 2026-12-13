#!/usr/bin/env python3
"""
Dynamic Emulation & Sandbox Tools (Phase 10)
=============================================

4 tools:
  - qiling_emulate: Qiling framework full-system emulation for firmware binaries
  - api_trace_dynamic: Dynamic API call tracing with dangerous function detection
  - sandbox_analyze: CAPE/Cuckoo sandbox analysis submission and result collection
  - firmware_dynamic_test: Integrated firmware dynamic testing (emulate + trace + fuzz)

Wraps backends: qiling_integration_architecture, api_tracer, cape_adapter, cuckoo_adapter
"""

import asyncio
import json
import logging
import os
import shutil
import subprocess
import tempfile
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


# Backend imports
_HAS_QILING = False
try:
    from src.analyzers_unified.binary.emulation.qiling_integration_architecture import (
        QilingConfig as _QilingConfig,
    )
    from src.analyzers_unified.binary.emulation.qiling_integration_architecture import (
        QilingSession as _QilingSession,
    )

    _HAS_QILING = True
except ImportError:
    pass

_HAS_API_TRACER = False
try:
    from src.analyzers_unified.binary.dynamic.api_tracer import ApiCategory as _ApiCategory
    from src.analyzers_unified.binary.dynamic.api_tracer import ApiSignature as _ApiSignature

    _HAS_API_TRACER = True
except ImportError:
    pass

_HAS_CAPE = False
try:
    from src.analyzers_unified.binary.sandbox.cape_adapter import CapeAdapter as _CapeAdapter

    _HAS_CAPE = True
except ImportError:
    pass

_HAS_CUCKOO = False
try:
    from src.analyzers_unified.binary.sandbox.cuckoo_adapter import (
        CuckooApiClient as _CuckooApiClient,
    )

    _HAS_CUCKOO = True
except ImportError:
    pass

try:
    import unicorn

    _HAS_UNICORN = True
except ImportError:
    _HAS_UNICORN = False


def _run_async(coro: Any) -> Any:
    """Run async coroutine synchronously."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor() as pool:
                future = pool.submit(asyncio.run, coro)
                return future.result(timeout=170)
        return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)


# Dangerous API categories for tracing
_DANGEROUS_APIS = {
    "strcpy": "CWE-120",
    "strcat": "CWE-120",
    "sprintf": "CWE-120",
    "gets": "CWE-120",
    "scanf": "CWE-120",
    "memcpy": "CWE-120",
    "system": "CWE-78",
    "popen": "CWE-78",
    "execve": "CWE-78",
    "free": "CWE-416",
    "realloc": "CWE-122",
    "printf": "CWE-134",
    "fprintf": "CWE-134",
    "open": "CWE-22",
    "fopen": "CWE-22",
    "recv": "CWE-120",
    "read": "CWE-120",
}


class QilingEmulateInput(BaseModel):
    binary_path: str = Field(default="", description="Binary to emulate")
    rootfs_path: str = Field(default="", description="Root filesystem path (for firmware)")
    arch: str = Field(default="auto", description="Architecture: auto/arm/mips/x86/x86_64")
    timeout: int = Field(default=60, description="Emulation timeout seconds")
    trace_syscalls: bool = Field(default=True, description="Trace system calls")


@tool("qiling_emulate", args_schema=QilingEmulateInput)
@standardize_tool_output
def qiling_emulate(
    binary_path: str = "",
    rootfs_path: str = "",
    arch: str = "auto",
    timeout: int = 60,
    trace_syscalls: bool = True,
) -> str:
    """Full-system emulation using Qiling framework for IoT firmware binaries.

    Supports ARM/MIPS/x86 Linux binaries with syscall interception and API hooking.
    Ideal for firmware binaries extracted from IoT devices.
    """
    t0 = time.time()
    result = {
        "tool": "qiling_emulate",
        "emulated": False,
        "instructions_executed": 0,
        "syscalls": [],
        "api_calls": [],
        "memory_map": [],
        "exit_code": None,
        "findings": [],
        "error": None,
    }

    # Resolve binary path
    if not binary_path:
        binary_path = str(ArtifactRegistry.find("target_binary") or "")
    if not binary_path or not os.path.isfile(binary_path):
        # Try firmware weak binaries
        weak = ArtifactRegistry.find("firmware_weak_binaries")
        extract_dir = ArtifactRegistry.find("firmware_extracted_path")
        if weak and extract_dir and isinstance(weak, list) and weak:
            binary_path = os.path.join(str(extract_dir), weak[0].get("path", ""))

    if not binary_path or not os.path.isfile(binary_path):
        result["error"] = f"Binary not found: {binary_path}"
        return json.dumps(
            {
                "tool": "qiling_emulate",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    # Resolve rootfs
    if not rootfs_path:
        extract_dir = ArtifactRegistry.find("firmware_extracted_path")
        if extract_dir and os.path.isdir(str(extract_dir)):
            rootfs_path = str(extract_dir)
            # Find squashfs-root or similar
            for d in os.listdir(rootfs_path):
                candidate = os.path.join(rootfs_path, d)
                if (
                    candidate
                    and os.path.isdir(candidate)
                    and ("root" in d.lower() or "fs" in d.lower())
                ):
                    rootfs_path = candidate
                    break

    # Auto-detect architecture
    if arch == "auto":
        arch = _detect_elf_arch_name(binary_path) or "x86_64"

    if _HAS_QILING:
        try:
            config = _QilingConfig(
                rootfs=rootfs_path or "/",
                ostype="linux",
                arch=arch,
                timeout=min(timeout, 170),
            )
            session = _QilingSession()
            setup_ok = _run_async(session.setup(binary_path))
            if setup_ok:
                emu_result = _run_async(
                    session.run(
                        binary_path=binary_path,
                        rootfs=rootfs_path or "/",
                        timeout=min(timeout, 170),
                    )
                )
                if isinstance(emu_result, dict):
                    result["emulated"] = True
                    result["instructions_executed"] = emu_result.get("instructions_executed", 0)
                    result["syscalls"] = emu_result.get("syscalls", [])[:100]
                    result["api_calls"] = emu_result.get("api_calls", [])[:100]
                    result["memory_map"] = emu_result.get("memory_map", [])[:50]
                    result["exit_code"] = emu_result.get("exit_code")
        except Exception as e:
            logger.warning("[qiling_emulate] Qiling failed: %s, trying QEMU fallback", e)
            result.update(_qemu_user_fallback(binary_path, arch, timeout))
    else:
        result.update(_qemu_user_fallback(binary_path, arch, timeout))

    ArtifactRegistry.register(
        "emulation_results",
        {
            "emulated": result["emulated"],
            "syscalls": result["syscalls"],
            "api_calls": result["api_calls"],
            "arch": arch,
        },
    )

    if result["syscalls"]:
        dangerous_syscalls = [
            s
            for s in result["syscalls"]
            if isinstance(s, dict) and s.get("name", "") in ("execve", "socket", "connect")
        ]
        if dangerous_syscalls:
            result["findings"].append(
                {
                    "type": "dangerous_syscalls",
                    "severity": "high",
                    "description": f"Emulation detected {len(dangerous_syscalls)} dangerous syscalls (execve/socket/connect)",
                }
            )

    return json.dumps(
        {
            "tool": "qiling_emulate",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _detect_elf_arch_name(fpath: str) -> Optional[str]:
    """Detect ELF architecture name for Qiling."""
    import struct

    try:
        with open(fpath, "rb") as f:
            magic = f.read(4)
            if magic != b"\x7fELF":
                return None
            f.seek(18)
            e_machine = struct.unpack("<H", f.read(2))[0]
        return {3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64", 8: "mips"}.get(e_machine)
    except Exception:
        return None


def _qemu_user_fallback(binary_path: str, arch: str, timeout: int) -> dict:
    """Fallback emulation using QEMU user mode."""
    res = {"emulated": False, "instructions_executed": 0, "syscalls": [], "api_calls": []}

    qemu_map = {
        "arm": "qemu-arm-static",
        "aarch64": "qemu-aarch64-static",
        "mips": "qemu-mips-static",
        "x86": "qemu-i386-static",
        "x86_64": "qemu-x86_64-static",
    }
    qemu_bin = qemu_map.get(arch)
    if not qemu_bin:
        return res

    # Try strace + qemu for syscall tracing
    try:
        cmd = ["strace", "-f", "-o", "/dev/stdout", qemu_bin, binary_path]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=min(timeout, 60),
            input=b"",
        )
        for line in proc.stderr.splitlines()[:200]:
            if "(" in line:
                syscall_name = line.split("(")[0].strip()
                if syscall_name:
                    res["syscalls"].append({"name": syscall_name, "raw": line[:100]})
        res["emulated"] = len(res["syscalls"]) > 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        # Try just qemu without strace
        try:
            proc = subprocess.run(
                [qemu_bin, binary_path],
                capture_output=True,
                text=True,
                timeout=min(timeout, 30),
                input=b"",
            )
            res["emulated"] = True
            res["exit_code"] = proc.returncode
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
    return res


class ApiTraceInput(BaseModel):
    target_binary: str = Field(default="", description="Binary to trace")
    filter_apis: str = Field(default="", description="Comma-separated API names to filter")
    duration: int = Field(default=30, description="Trace duration seconds")


@tool("api_trace_dynamic", args_schema=ApiTraceInput)
@standardize_tool_output
def api_trace_dynamic(target_binary: str = "", filter_apis: str = "", duration: int = 30) -> str:
    """Dynamic API call tracing to identify dangerous function usage patterns.

    Traces library calls (malloc/free/strcpy/system etc.) and identifies vulnerability patterns.
    Uses ltrace/strace as portable fallback when API tracer backend unavailable.
    """
    t0 = time.time()
    result = {
        "tool": "api_trace_dynamic",
        "api_calls": [],
        "dangerous_calls": [],
        "call_frequency": {},
        "patterns": [],
        "findings": [],
        "error": None,
    }

    target = target_binary or str(ArtifactRegistry.find("target_binary") or "")
    if not target or not os.path.isfile(target):
        result["error"] = f"Binary not found: {target}"
        return json.dumps(
            {
                "tool": "api_trace_dynamic",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    api_filter = [a.strip() for a in filter_apis.split(",") if a.strip()] if filter_apis else None

    # Try ltrace (most portable for library call tracing)
    try:
        cmd = [
            "ltrace",
            "-e",
            "*" if not api_filter else "+".join(api_filter),
            "-o",
            "/dev/stdout",
            "-S",
            target,
        ]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=min(duration + 5, 60),
            input=b"",
        )
        output = proc.stdout + proc.stderr
        for line in output.splitlines()[:1000]:
            line = line.strip()
            if not line or line.startswith("+") or line.startswith("---"):
                continue
            # Parse ltrace output: func_name(args) = retval
            if "(" in line:
                func_name = line.split("(")[0].strip()
                if func_name.startswith("SYS_"):
                    func_name = func_name[4:]
                call = {"function": func_name, "raw": line[:150]}
                result["api_calls"].append(call)

                # Track frequency
                result["call_frequency"][func_name] = result["call_frequency"].get(func_name, 0) + 1

                # Detect dangerous calls
                if func_name in _DANGEROUS_APIS:
                    call["cwe"] = _DANGEROUS_APIS[func_name]
                    result["dangerous_calls"].append(call)
    except FileNotFoundError:
        # Fallback to strace
        try:
            cmd = ["strace", "-f", "-e", "trace=all", target]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=min(duration + 5, 60),
                input=b"",
            )
            for line in proc.stderr.splitlines()[:500]:
                if "(" in line:
                    func = line.split("(")[0].strip()
                    result["api_calls"].append({"function": func, "raw": line[:100]})
                    result["call_frequency"][func] = result["call_frequency"].get(func, 0) + 1
        except (FileNotFoundError, subprocess.TimeoutExpired):
            result["error"] = "Neither ltrace nor strace available"
    except subprocess.TimeoutExpired:
        pass  # Partial results are OK

    # Detect vulnerability patterns
    freq = result["call_frequency"]
    if freq.get("malloc", 0) > freq.get("free", 0) * 1.5:
        result["patterns"].append(
            {
                "type": "memory_leak",
                "description": f"malloc({freq.get('malloc', 0)}) >> free({freq.get('free', 0)}) - potential memory leak",
            }
        )
    if freq.get("free", 0) > 0 and any(
        c.get("function") == "free" for c in result["api_calls"][-10:]
    ):
        result["patterns"].append(
            {
                "type": "late_free_pattern",
                "description": "free() calls near end of execution - check for UAF",
            }
        )

    ArtifactRegistry.register("api_trace_logs", result["api_calls"][:200])
    ArtifactRegistry.register("dangerous_api_calls", result["dangerous_calls"])

    if result["dangerous_calls"]:
        result["findings"].append(
            {
                "type": "dangerous_api_usage",
                "severity": "high",
                "description": f"Traced {len(result['dangerous_calls'])} dangerous API calls at runtime",
            }
        )

    return json.dumps(
        {
            "tool": "api_trace_dynamic",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


class SandboxInput(BaseModel):
    sample_path: str = Field(default="", description="Sample to analyze in sandbox")
    sandbox_type: str = Field(default="auto", description="Sandbox: auto/cape/cuckoo/local")
    timeout: int = Field(default=120, description="Analysis timeout")


@tool("sandbox_analyze", args_schema=SandboxInput)
@standardize_tool_output
def sandbox_analyze(sample_path: str = "", sandbox_type: str = "auto", timeout: int = 120) -> str:
    """Submit sample to CAPE/Cuckoo sandbox for behavior analysis.

    Collects: process behavior, network activity, file operations, registry changes.
    Falls back to local strace-based sandbox when remote sandbox unavailable.
    """
    t0 = time.time()
    result = {
        "tool": "sandbox_analyze",
        "sandbox_used": "none",
        "behavior": {},
        "network": [],
        "file_ops": [],
        "processes": [],
        "findings": [],
        "error": None,
    }

    sample = sample_path or str(ArtifactRegistry.find("target_binary") or "")
    if not sample or not os.path.isfile(sample):
        result["error"] = f"Sample not found: {sample}"
        return json.dumps(
            {
                "tool": "sandbox_analyze",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    used = False
    if sandbox_type in ("auto", "cape") and _HAS_CAPE:
        try:
            adapter = _CapeAdapter()
            task_id = _run_async(adapter.submit(sample))
            if task_id:
                report = _run_async(adapter.get_report(task_id, timeout=min(timeout, 170)))
                if isinstance(report, dict):
                    result["sandbox_used"] = "cape"
                    result["behavior"] = report.get("behavior", {})
                    result["network"] = report.get("network", [])[:50]
                    result["file_ops"] = report.get("file_operations", [])[:50]
                    result["processes"] = report.get("processes", [])[:20]
                    used = True
        except Exception as e:
            logger.warning("[sandbox_analyze] CAPE failed: %s", e)

    if not used and sandbox_type in ("auto", "cuckoo") and _HAS_CUCKOO:
        try:
            client = _CuckooApiClient()
            task_id = _run_async(client.submit(sample))
            if task_id:
                status = _run_async(client.status(task_id))
                if status:
                    result["sandbox_used"] = "cuckoo"
                    result["behavior"] = (
                        status if isinstance(status, dict) else {"status": str(status)}
                    )
                    used = True
        except Exception as e:
            logger.warning("[sandbox_analyze] Cuckoo failed: %s", e)

    if not used:
        # Local strace-based sandbox
        result.update(_local_sandbox(sample, timeout))

    ArtifactRegistry.register("sandbox_report", result)

    if result["network"]:
        result["findings"].append(
            {
                "type": "network_activity",
                "severity": "high",
                "description": f"Sandbox detected {len(result['network'])} network connections",
            }
        )
    if result["file_ops"]:
        result["findings"].append(
            {
                "type": "file_operations",
                "severity": "medium",
                "description": f"Sandbox detected {len(result['file_ops'])} file operations",
            }
        )

    return json.dumps(
        {
            "tool": "sandbox_analyze",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _local_sandbox(sample: str, timeout: int) -> dict:
    """Local strace-based sandbox analysis."""
    res = {
        "sandbox_used": "local_strace",
        "behavior": {},
        "network": [],
        "file_ops": [],
        "processes": [],
    }
    try:
        cmd = ["strace", "-f", "-e", "trace=network,file,process", "-o", "/dev/stdout", sample]
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=min(timeout, 30),
            input=b"",
        )
        output = proc.stdout + proc.stderr
        for line in output.splitlines()[:500]:
            if "connect(" in line or "socket(" in line:
                res["network"].append({"raw": line[:150]})
            elif "open(" in line or "write(" in line or "unlink(" in line:
                res["file_ops"].append({"raw": line[:150]})
            elif "execve(" in line or "fork(" in line or "clone(" in line:
                res["processes"].append({"raw": line[:150]})

        res["behavior"] = {
            "network_calls": len(res["network"]),
            "file_ops": len(res["file_ops"]),
            "process_ops": len(res["processes"]),
        }
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        res["error"] = f"Local sandbox failed: {e}"
    return res


class FirmwareDynTestInput(BaseModel):
    focus_binary: str = Field(default="", description="Specific binary in firmware to test")
    test_mode: str = Field(default="auto", description="Mode: auto/emulate/trace/fuzz")


@tool("firmware_dynamic_test", args_schema=FirmwareDynTestInput)
@standardize_tool_output
def firmware_dynamic_test(focus_binary: str = "", test_mode: str = "auto") -> str:
    """Integrated firmware dynamic testing: emulate extracted binaries, trace APIs, fuzz inputs.

    Orchestrates: Qiling emulation → API tracing → targeted fuzzing for firmware binaries.
    Automatically selects the weakest-protected binary from firmware_binary_inventory.
    """
    t0 = time.time()
    result = {
        "tool": "firmware_dynamic_test",
        "tested_binaries": [],
        "emulation_results": [],
        "trace_results": [],
        "findings": [],
        "error": None,
    }

    extract_dir = ArtifactRegistry.find("firmware_extracted_path")
    weak_binaries = ArtifactRegistry.find("firmware_weak_binaries")
    fw_arch = ArtifactRegistry.find("firmware_arch")

    if not extract_dir:
        result["error"] = (
            "No extracted firmware - run firmware_extract + firmware_binary_inventory first"
        )
        return json.dumps(
            {
                "tool": "firmware_dynamic_test",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    extract_dir = str(extract_dir)

    # Select binaries to test
    test_targets = []
    if focus_binary:
        fp = os.path.join(extract_dir, focus_binary)
        if fp and os.path.isfile(fp):
            test_targets.append({"path": focus_binary, "full_path": fp})
    elif weak_binaries and isinstance(weak_binaries, list):
        for wb in weak_binaries[:5]:
            fp = os.path.join(extract_dir, wb.get("path", ""))
            if fp and os.path.isfile(fp):
                test_targets.append(
                    {"path": wb["path"], "full_path": fp, "missing": wb.get("missing", [])}
                )
    else:
        # Scan for binaries
        components = ArtifactRegistry.find("firmware_components")
        if isinstance(components, dict):
            for elf in components.get("elf_binaries", [])[:5]:
                fp = os.path.join(extract_dir, elf.get("path", ""))
                if fp and os.path.isfile(fp):
                    test_targets.append({"path": elf["path"], "full_path": fp})

    if not test_targets:
        result["error"] = "No testable binaries found in firmware"
        return json.dumps(
            {
                "tool": "firmware_dynamic_test",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    for target in test_targets[:3]:  # Test max 3 binaries
        binary_result = {"binary": target["path"], "emulation": None, "trace": None}

        if test_mode in ("auto", "trace"):
            # Quick API trace
            try:
                trace_out = api_trace_dynamic.invoke(
                    {
                        "target_binary": target["full_path"],
                        "duration": 10,
                    }
                )
                binary_result["trace"] = "completed"
                result["trace_results"].append(target["path"])
            except Exception as e:
                binary_result["trace"] = f"failed: {e}"

        if test_mode in ("auto", "emulate"):
            # Qiling emulation
            try:
                emu_out = qiling_emulate.invoke(
                    {
                        "binary_path": target["full_path"],
                        "rootfs_path": extract_dir,
                        "arch": str(fw_arch) if fw_arch else "auto",
                        "timeout": 30,
                    }
                )
                binary_result["emulation"] = "completed"
                result["emulation_results"].append(target["path"])
            except Exception as e:
                binary_result["emulation"] = f"failed: {e}"

        result["tested_binaries"].append(binary_result)

    ArtifactRegistry.register("firmware_dynamic_results", result["tested_binaries"])

    tested = len(result["tested_binaries"])
    result["findings"].append(
        {
            "type": "firmware_dynamic_testing",
            "severity": "info",
            "description": f"Dynamic tested {tested} firmware binaries ({len(result['emulation_results'])} emulated, {len(result['trace_results'])} traced)",
        }
    )

    return json.dumps(
        {
            "tool": "firmware_dynamic_test",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


# =============================================================================
# Tool 5: qemu_system_emulate — QEMU全系统仿真编排器
# =============================================================================


class QemuSystemInput(BaseModel):
    firmware_path: str = Field(default="", description="Path to firmware image or extracted rootfs")
    arch: str = Field(default="auto", description="Architecture: auto/mips/mipsel/arm/aarch64/x86")
    timeout: int = Field(default=120, description="Emulation timeout in seconds")
    network_scan: bool = Field(default=True, description="Run network scan after boot")


@tool("qemu_system_emulate", args_schema=QemuSystemInput)
@standardize_tool_output
def qemu_system_emulate(
    firmware_path: str = "",
    arch: str = "auto",
    timeout: int = 120,
    network_scan: bool = True,
) -> str:
    """Full-system firmware emulation using QEMU system mode with networking.

    Workflow: detect arch → create disk image → start QEMU with virtual network →
    wait for boot → port scan → attempt default credential login → collect results.
    Falls back to Qiling/QEMU user-mode if system emulation unavailable.
    """
    t0 = time.time()
    result = {
        "tool": "qemu_system_emulate",
        "emulated": False,
        "arch": arch,
        "boot_detected": False,
        "services_found": [],
        "open_ports": [],
        "credential_test_results": [],
        "console_output": "",
        "network_info": {},
        "findings": [],
    }

    # Resolve firmware path
    fw_path = firmware_path
    if not fw_path:
        fw_path = ArtifactRegistry.find("firmware_extracted_path") or ""
    if not fw_path:
        fw_path = (
            ArtifactRegistry.find("firmware_path") or ArtifactRegistry.find("target_binary") or ""
        )
    if not fw_path or not os.path.exists(fw_path):
        result["error"] = f"Firmware not found: {fw_path}"
        return json.dumps(
            {
                "tool": "qemu_system_emulate",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    # Auto-detect architecture
    if arch == "auto":
        arch = _detect_firmware_arch(fw_path)
        result["arch"] = arch

    if not arch or arch == "unknown":
        result["error"] = "Cannot detect firmware architecture"
        result["findings"].append(
            {
                "type": "arch_detection_failed",
                "severity": "info",
                "description": "Could not auto-detect firmware architecture. Specify manually.",
            }
        )
        return json.dumps(
            {
                "tool": "qemu_system_emulate",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    # Map arch to QEMU system binary
    qemu_system_map = {
        "mips": "qemu-system-mips",
        "mipsel": "qemu-system-mipsel",
        "arm": "qemu-system-arm",
        "aarch64": "qemu-system-aarch64",
        "x86": "qemu-system-i386",
        "x86_64": "qemu-system-x86_64",
    }
    qemu_bin = qemu_system_map.get(arch)
    if not qemu_bin or not shutil.which(qemu_bin):
        # Fallback to QEMU user mode
        logger.info(f"[qemu_system_emulate] {qemu_bin} not found, falling back to user-mode")
        result["fallback"] = "qemu_user_mode"
        user_result = _qemu_user_fallback(fw_path, arch, timeout)
        result.update(user_result)
        return json.dumps(
            {
                "tool": "qemu_system_emulate",
                "status": "success",
                "data": result,
                "elapsed_seconds": round(time.time() - t0, 2),
            },
            ensure_ascii=False,
            default=str,
        )

    # Create temporary workspace
    work_dir = tempfile.mkdtemp(prefix="qemu_sys_")
    qemu_proc = None

    try:
        # Prepare disk image
        disk_img = os.path.join(work_dir, "firmware.qcow2")
        _prepare_qemu_disk(fw_path, disk_img, arch, work_dir)

        # QEMU machine type
        machine_map = {
            "mips": "malta",
            "mipsel": "malta",
            "arm": "virt",
            "aarch64": "virt",
            "x86": "pc",
            "x86_64": "pc",
        }
        machine = machine_map.get(arch, "virt")

        # Build QEMU command with user-mode networking (no root needed)
        serial_log = os.path.join(work_dir, "serial.log")
        hostfwd_ports = "hostfwd=tcp::2222-:22,hostfwd=tcp::8080-:80,hostfwd=tcp::2323-:23,hostfwd=tcp::4443-:443"
        cmd = [
            qemu_bin,
            "-M",
            machine,
            "-m",
            "256M",
            "-nographic",
            "-serial",
            f"file:{serial_log}",
            "-netdev",
            f"user,id=net0,{hostfwd_ports}",
            "-device",
            "virtio-net-pci,netdev=net0" if arch not in ("mips", "mipsel") else "e1000,netdev=net0",
            "-no-reboot",
        ]

        # Add kernel/rootfs based on what we have
        kernel_path = _find_kernel(fw_path, work_dir)
        if kernel_path:
            cmd.extend(["-kernel", kernel_path])
            rootfs = _find_rootfs(fw_path, work_dir)
            if rootfs:
                cmd.extend(
                    [
                        "-drive",
                        (
                            f"file={rootfs},format=raw,if=virtio"
                            if arch not in ("mips", "mipsel")
                            else f"file={rootfs},format=raw"
                        ),
                    ]
                )
        elif disk_img and os.path.isfile(disk_img):
            cmd.extend(["-drive", f"file={disk_img},format=qcow2"])
        else:
            # Try raw firmware image directly
            cmd.extend(["-drive", f"file={fw_path},format=raw"])

        # Start QEMU
        logger.info(f"[qemu_system_emulate] Starting: {' '.join(cmd[:6])}...")
        qemu_proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=work_dir,
        )

        # Wait for boot with timeout
        import select

        boot_deadline = time.time() + min(timeout, 90)
        boot_keywords = [b"login:", b"#", b"$", b"Password:", b"BusyBox", b"Welcome"]

        while time.time() < boot_deadline:
            time.sleep(2)
            if qemu_proc.poll() is not None:
                break
            # Check serial log for boot indicators
            if serial_log and os.path.isfile(serial_log):
                try:
                    with open(serial_log, "rb") as sl:
                        log_content = sl.read()
                    for kw in boot_keywords:
                        if kw in log_content:
                            result["boot_detected"] = True
                            break
                except Exception:
                    pass
            if result["boot_detected"]:
                break

        # Read console output
        if serial_log and os.path.isfile(serial_log):
            try:
                with open(serial_log, errors="replace") as sl:
                    result["console_output"] = sl.read()[-2000:]  # Last 2000 chars
            except Exception:
                pass

        result["emulated"] = True

        # Network scan if boot detected
        if result["boot_detected"] and network_scan:
            _scan_emulated_services(result)
            _try_default_credentials(result)

        # Analyze console output for findings
        _analyze_console_output(result)

    except Exception as e:
        result["error"] = str(e)[:300]
        logger.warning(f"[qemu_system_emulate] Error: {e}")
    finally:
        # Cleanup QEMU process
        if qemu_proc and qemu_proc.poll() is None:
            qemu_proc.terminate()
            try:
                qemu_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                qemu_proc.kill()
        # Cleanup workspace
        try:
            shutil.rmtree(work_dir, ignore_errors=True)
        except Exception:
            pass

    ArtifactRegistry.register(
        "qemu_system_results",
        {
            "emulated": result["emulated"],
            "arch": result["arch"],
            "services": result["services_found"],
            "open_ports": result["open_ports"],
        },
    )

    return json.dumps(
        {
            "tool": "qemu_system_emulate",
            "status": "success",
            "data": result,
            "elapsed_seconds": round(time.time() - t0, 2),
        },
        ensure_ascii=False,
        default=str,
    )


def _detect_firmware_arch(fw_path: str) -> str:
    """Detect firmware architecture from extracted binaries or file headers."""
    # Check ArtifactRegistry first
    cached_arch = ArtifactRegistry.find("firmware_arch")
    if cached_arch:
        return cached_arch

    # If directory (extracted rootfs), scan for ELF files
    if fw_path and os.path.isdir(fw_path):
        for root, dirs, files in os.walk(fw_path):
            for fname in files[:50]:
                fpath = os.path.join(root, fname)
                arch = _detect_elf_arch_name(fpath)
                if arch:
                    ArtifactRegistry.register("firmware_arch", arch)
                    return arch

    # If file, check ELF header
    arch = _detect_elf_arch_name(fw_path)
    if arch:
        return arch

    # Try file command first
    try:
        out = subprocess.run(["file", fw_path], capture_output=True, text=True, timeout=5)
        text = out.stdout.lower()
        if "mips" in text:
            result = "mipsel" if "lsb" in text else "mips"
            ArtifactRegistry.register("firmware_arch", result)
            return result
        if "arm" in text:
            result = "aarch64" if "aarch64" in text else "arm"
            ArtifactRegistry.register("firmware_arch", result)
            return result
        if "x86-64" in text or "x86_64" in text:
            ArtifactRegistry.register("firmware_arch", "x86_64")
            return "x86_64"
        if "x86" in text or "i386" in text:
            ArtifactRegistry.register("firmware_arch", "x86")
            return "x86"
    except Exception:
        pass

    # Try binwalk scan for raw firmware images (TP-Link/uImage headers)
    try:
        out = subprocess.run(["binwalk", fw_path], capture_output=True, text=True, timeout=30)
        bw_text = out.stdout
        if "MIPS" in bw_text or "mips" in bw_text.lower():
            # Check MIPS endianness from uImage line, not SquashFS
            is_mipsel = False
            for line in bw_text.splitlines():
                ll = line.lower()
                if "mips" in ll and ("mipsel" in ll or "mips32el" in ll):
                    is_mipsel = True
                    break
            # Also check extracted ELFs for definitive endianness
            extracted_path = ArtifactRegistry.find("firmware_extracted_path")
            if extracted_path and os.path.isdir(str(extracted_path)):
                for r, _d, fls in os.walk(str(extracted_path)):
                    for fn in fls[:20]:
                        fp = os.path.join(r, fn)
                        ea = _detect_elf_arch_name(fp)
                        if ea:
                            ArtifactRegistry.register("firmware_arch", ea)
                            return ea
            result = "mipsel" if is_mipsel else "mips"
            ArtifactRegistry.register("firmware_arch", result)
            return result
        bw_lower = bw_text.lower()
        if "arm" in bw_lower:
            result = "aarch64" if "aarch64" in bw_lower else "arm"
            ArtifactRegistry.register("firmware_arch", result)
            return result
    except Exception:
        pass

    # Try scanning extracted rootfs from ArtifactRegistry
    extracted_path = ArtifactRegistry.find("firmware_extracted_path")
    if extracted_path and os.path.isdir(str(extracted_path)):
        for root, _dirs, files in os.walk(str(extracted_path)):
            for fname in files[:50]:
                fpath = os.path.join(root, fname)
                arch = _detect_elf_arch_name(fpath)
                if arch:
                    ArtifactRegistry.register("firmware_arch", arch)
                    return arch

    return "unknown"


def _prepare_qemu_disk(fw_path: str, disk_img: str, arch: str, work_dir: str) -> None:
    """Prepare a QEMU disk image from firmware."""
    if fw_path and os.path.isdir(fw_path):
        # Create raw disk from rootfs directory
        raw_img = os.path.join(work_dir, "rootfs.raw")
        try:
            # Create a raw disk image and copy rootfs
            subprocess.run(
                ["dd", "if=/dev/zero", f"of={raw_img}", "bs=1M", "count=256"],
                capture_output=True,
                timeout=30,
            )
            # Try to make ext4 filesystem
            subprocess.run(
                ["mkfs.ext4", "-F", "-d", fw_path, raw_img],
                capture_output=True,
                timeout=60,
            )
            # Convert to qcow2
            subprocess.run(
                ["qemu-img", "convert", "-f", "raw", "-O", "qcow2", raw_img, disk_img],
                capture_output=True,
                timeout=30,
            )
        except Exception as e:
            logger.debug(f"[qemu_system_emulate] Disk prep failed: {e}")
    elif fw_path and os.path.isfile(fw_path):
        # Convert raw firmware to qcow2
        try:
            subprocess.run(
                ["qemu-img", "convert", "-f", "raw", "-O", "qcow2", fw_path, disk_img],
                capture_output=True,
                timeout=30,
            )
        except Exception:
            shutil.copy2(fw_path, disk_img)


def _find_kernel(fw_path: str, work_dir: str) -> str:
    """Find Linux kernel in extracted firmware."""
    if fw_path and os.path.isdir(fw_path):
        for name in ("vmlinux", "vmlinuz", "zImage", "uImage", "Image"):
            for root, dirs, files in os.walk(fw_path):
                if name in files:
                    return os.path.join(root, name)
    return ""


def _find_rootfs(fw_path: str, work_dir: str) -> str:
    """Find rootfs image in extracted firmware."""
    if fw_path and os.path.isdir(fw_path):
        for name in ("rootfs.squashfs", "root.squashfs", "rootfs.img", "rootfs.jffs2"):
            for root, dirs, files in os.walk(fw_path):
                if name in files:
                    return os.path.join(root, name)
        # Check for squashfs-root directory
        for root, dirs, files in os.walk(fw_path):
            if "squashfs-root" in dirs:
                return os.path.join(root, "squashfs-root")
    return ""


def _scan_emulated_services(result: dict) -> None:
    """Scan emulated firmware for open services via forwarded ports."""
    import socket

    port_map = {2222: "ssh", 8080: "http", 2323: "telnet", 4443: "https"}

    for local_port, service_name in port_map.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            if sock.connect_ex(("127.0.0.1", local_port)) == 0:
                result["open_ports"].append(local_port)
                # Try to grab banner
                try:
                    banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
                except Exception:
                    banner = ""
                result["services_found"].append(
                    {
                        "port": local_port,
                        "service": service_name,
                        "banner": banner[:200],
                    }
                )
            sock.close()
        except Exception:
            pass


def _try_default_credentials(result: dict) -> None:
    """Try default credentials against detected services."""
    import socket

    default_creds = [
        ("root", ""),
        ("root", "root"),
        ("root", "admin"),
        ("root", "toor"),
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", "1234"),
        ("admin", ""),
        ("user", "user"),
        ("ubnt", "ubnt"),
    ]

    for svc in result["services_found"]:
        port = svc["port"]
        service = svc["service"]

        if service == "telnet":
            for user, pwd in default_creds[:5]:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(5)
                    sock.connect(("127.0.0.1", port))
                    # Wait for prompt
                    data = sock.recv(4096).decode("utf-8", errors="replace")
                    if "login" in data.lower() or "username" in data.lower():
                        sock.send(f"{user}\n".encode())
                        time.sleep(1)
                        data = sock.recv(4096).decode("utf-8", errors="replace")
                        if "password" in data.lower():
                            sock.send(f"{pwd}\n".encode())
                            time.sleep(1)
                            data = sock.recv(4096).decode("utf-8", errors="replace")
                            if "#" in data or "$" in data or ">" in data:
                                result["credential_test_results"].append(
                                    {
                                        "service": service,
                                        "port": port,
                                        "user": user,
                                        "password": pwd or "(empty)",
                                        "success": True,
                                    }
                                )
                                result["findings"].append(
                                    {
                                        "type": "default_credential_login",
                                        "severity": "critical",
                                        "title": f"Default credential login successful: {service}:{port} ({user}:{pwd or 'empty'})",
                                        "description": f"Successfully logged in to {service} on port {port} with default credentials {user}:{pwd or '(empty)'}",
                                    }
                                )
                    sock.close()
                except Exception:
                    pass


def _analyze_console_output(result: dict) -> None:
    """Analyze QEMU console output for security findings."""
    console = result.get("console_output", "")
    if not console:
        return

    # Check for concerning boot messages
    if "Kernel panic" in console:
        result["findings"].append(
            {
                "type": "kernel_panic",
                "severity": "info",
                "description": "Kernel panic during boot — firmware may need specific hardware emulation",
            }
        )
    if "Segmentation fault" in console or "segfault" in console.lower():
        result["findings"].append(
            {
                "type": "segfault_during_boot",
                "severity": "medium",
                "description": "Segmentation fault during boot — potential memory corruption vulnerability",
            }
        )
    if re.search(r"(?i)password\s*[:=]\s*\S+", console):
        result["findings"].append(
            {
                "type": "password_in_console",
                "severity": "high",
                "description": "Password visible in boot console output",
            }
        )
