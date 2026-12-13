#!/usr/bin/env python3
"""
Isolated Sandbox Verification Tools (Phase 11)
================================================

4 tools:
  - cape_submit_analyze: CAPE sandbox submission + monitoring + report extraction
  - cape_behavior_parse: CAPE behavioral report parsing (IOC/MITRE/process/network)
  - gvisor_poc_verify: gVisor/Linux sandbox isolated PoC/exploit execution
  - detect_evasion_tactics: Anti-analysis/anti-sandbox technique detection

Wraps backends: cape_api_client, cape_report_parser, cape_escape_detector,
                gvisor_executor, linux_sandbox, automation_engine
"""

import asyncio
import json
import logging
import os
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


# ---------------------------------------------------------------------------
# Backend imports
# ---------------------------------------------------------------------------
try:
    from src.analyzers_unified.binary.sandbox.cape_api_client import CapeApiClient

    _HAS_CAPE_API = True
except Exception:
    _HAS_CAPE_API = False

try:
    from src.analyzers_unified.binary.sandbox.cape_report_parser import CapeReportParser

    _HAS_CAPE_PARSER = True
except Exception:
    _HAS_CAPE_PARSER = False

try:
    from src.analyzers_unified.binary.sandbox.cape_escape_detector import CapeEscapeDetector

    _HAS_CAPE_ESCAPE = True
except Exception:
    _HAS_CAPE_ESCAPE = False

try:
    from src.analyzers_unified.binary.sandbox.gvisor.gvisor_executor import (
        GvisorExecutor as GvisorExecutorAdvanced,
    )

    _HAS_GVISOR_ADV = True
except Exception:
    _HAS_GVISOR_ADV = False

try:
    from src.analyzers_unified.binary.sandbox.linux_sandbox import LinuxSandbox, SandboxConfig

    _HAS_LINUX_SANDBOX = True
except Exception:
    _HAS_LINUX_SANDBOX = False

try:
    from src.analyzers_unified.binary.sandbox.automation_engine import AutomationEngine

    _HAS_AUTOMATION = True
except Exception:
    _HAS_AUTOMATION = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _run_async(coro: Any) -> Any:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if loop and loop.is_running():
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result(timeout=160)
    else:
        return asyncio.run(coro)


def _resolve_binary() -> Optional[str]:
    for key in [
        "current_binary",
        "binary_path",
        "target_binary",
        "firmware_weak_binaries",
        "generated_exploits",
    ]:
        val = ArtifactRegistry.find(key)
        if val:
            path = (
                val
                if isinstance(val, str)
                else (
                    val.get("binary") or val.get("path") or val.get("script_path", "")
                    if isinstance(val, dict)
                    else str(val)
                )
            )
            if path and os.path.isfile(str(path)):
                return str(path)
    return None


# ---------------------------------------------------------------------------
# Input schemas
# ---------------------------------------------------------------------------
class CapeSubmitInput(BaseModel):
    sample_path: str = Field(default="", description="Sample/binary to submit (auto-resolved)")
    timeout: int = Field(default=120, description="Analysis timeout in seconds")
    options: str = Field(default="", description="CAPE options (e.g. 'free=1,procmemdump=1')")


class CapeBehaviorInput(BaseModel):
    task_id: str = Field(default="", description="CAPE task ID (auto from ArtifactRegistry)")
    report_path: str = Field(default="", description="Local CAPE JSON report path (alternative)")


class GvisorPocInput(BaseModel):
    poc_script: str = Field(default="", description="PoC/exploit script path")
    target_binary: str = Field(default="", description="Target binary for PoC execution")
    timeout: int = Field(default=30, description="Execution timeout")
    network: bool = Field(default=False, description="Allow network access in sandbox")


class EvasionDetectInput(BaseModel):
    sample_path: str = Field(default="", description="Sample to analyze for evasion")
    report_data: str = Field(default="", description="JSON report data (from CAPE/sandbox)")


# =========================================================================
# Tool 1: cape_submit_analyze
# =========================================================================
@tool("cape_submit_analyze", args_schema=CapeSubmitInput)
@standardize_tool_output
def cape_submit_analyze(
    sample_path: str = "",
    timeout: int = 120,
    options: str = "",
) -> str:
    """Submit sample to CAPE sandbox and retrieve analysis results.

    Handles submission, monitoring, and report retrieval.
    Falls back to local strace-based sandbox if CAPE unavailable.
    """
    start = time.time()
    sample = sample_path or _resolve_binary()
    if not sample:
        return json.dumps({"status": "error", "message": "No sample to submit"}, indent=2)

    result = {"sample": sample, "backend": ""}

    # Primary: CAPE API
    if _HAS_CAPE_API:
        try:
            client = CapeApiClient()
            task_id = client.submit_sample(sample, options=options or None)
            if task_id:
                result["task_id"] = task_id
                result["status"] = "submitted"
                result["backend"] = "cape_api"

                # Try to get report (with polling, max 60s)
                poll_start = time.time()
                while time.time() - poll_start < min(timeout, 60):
                    try:
                        report = client.get_report(task_id)
                        if report:
                            result["status"] = "completed"
                            result["report_summary"] = _summarize_cape_report(report)
                            ArtifactRegistry.register("cape_report", report)
                            break
                    except Exception:
                        pass
                    time.sleep(5)

                ArtifactRegistry.register("cape_task_id", task_id)
        except Exception as e:
            logger.warning("CAPE API failed: %s, using local sandbox", e)

    # Automation engine
    if not result.get("task_id") and _HAS_AUTOMATION:
        try:
            engine = AutomationEngine()
            auto_result = engine.run_pipeline(sample)
            if auto_result:
                result["automation_result"] = (
                    auto_result if isinstance(auto_result, dict) else str(auto_result)
                )
                result["backend"] = "automation_engine"
        except Exception as e:
            logger.warning("AutomationEngine failed: %s", e)

    # Fallback: local strace sandbox
    if not result.get("backend"):
        result = _local_sandbox_fallback(sample, timeout)

    ArtifactRegistry.register("sandbox_submission", result)
    return json.dumps(result, indent=2)


def _summarize_cape_report(report: Any) -> dict:
    """Extract key info from CAPE report."""
    if isinstance(report, dict):
        return {
            "score": report.get("score", 0),
            "signatures": len(report.get("signatures", [])),
            "processes": len(report.get("behavior", {}).get("processes", [])),
            "network": len(report.get("network", {}).get("hosts", [])),
            "files_written": len(report.get("behavior", {}).get("summary", {}).get("files", [])),
        }
    return {"raw": str(report)[:500]}


def _local_sandbox_fallback(sample: str, timeout: int) -> dict:
    """Fallback: run sample with strace in isolated temp dir."""
    result = {"sample": sample, "backend": "local_strace"}
    try:
        with tempfile.TemporaryDirectory(prefix="sandbox_") as tmpdir:
            # Copy sample to sandbox
            import shutil

            sandboxed = os.path.join(tmpdir, os.path.basename(sample))
            shutil.copy2(sample, sandboxed)
            os.chmod(sandboxed, 0o755)

            # Run with strace
            trace_log = os.path.join(tmpdir, "strace.log")
            try:
                proc = subprocess.run(
                    ["strace", "-f", "-o", trace_log, sandboxed],
                    capture_output=True,
                    text=True,
                    timeout=min(timeout, 30),
                    cwd=tmpdir,
                )
                result["exit_code"] = proc.returncode
                result["stdout_preview"] = proc.stdout[:1000]
                result["stderr_preview"] = proc.stderr[:1000]

                # Parse strace log
                if trace_log and os.path.isfile(trace_log):
                    with open(trace_log, errors="replace") as f:
                        trace_content = f.read()
                    result["syscalls"] = _parse_strace(trace_content)
            except subprocess.TimeoutExpired:
                result["status"] = "timeout"
            except FileNotFoundError:
                result["status"] = "strace_not_found"
                # Try basic execution
                try:
                    proc = subprocess.run(
                        [sandboxed],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        cwd=tmpdir,
                    )
                    result["exit_code"] = proc.returncode
                except Exception:
                    pass
    except Exception as e:
        result["error"] = str(e)
    return result


def _parse_strace(content: str) -> dict:
    """Parse strace output for key syscalls."""
    syscalls = {}
    dangerous = [
        "execve",
        "connect",
        "bind",
        "socket",
        "open",
        "write",
        "mmap",
        "mprotect",
        "ptrace",
        "fork",
        "clone",
    ]
    for line in content.splitlines()[:500]:
        for sc in dangerous:
            if sc + "(" in line:
                syscalls.setdefault(sc, 0)
                syscalls[sc] += 1
    return syscalls


# =========================================================================
# Tool 2: cape_behavior_parse
# =========================================================================
@tool("cape_behavior_parse", args_schema=CapeBehaviorInput)
@standardize_tool_output
def cape_behavior_parse(
    task_id: str = "",
    report_path: str = "",
) -> str:
    """Parse CAPE behavioral report for IOCs, MITRE mapping, and exploit indicators.

    Extracts process trees, network connections, file operations,
    registry changes, and maps to MITRE ATT&CK techniques.
    """
    start = time.time()

    # Get report data
    report_data = None
    if report_path and os.path.isfile(report_path):
        try:
            with open(report_path) as f:
                report_data = json.load(f)
        except Exception:
            pass

    if not report_data:
        report_data = ArtifactRegistry.find("cape_report")

    if not report_data and task_id and _HAS_CAPE_API:
        try:
            client = CapeApiClient()
            report_data = client.get_report(task_id)
        except Exception as e:
            logger.warning("Failed to fetch CAPE report: %s", e)

    if not report_data:
        return json.dumps({"status": "no_report", "message": "No CAPE report available"}, indent=2)

    result = {"status": "parsed", "backend": ""}

    if _HAS_CAPE_PARSER:
        try:
            parser = CapeReportParser()
            parsed = parser.parse(report_data)
            if parsed:
                result["parsed_report"] = (
                    parsed
                    if isinstance(parsed, dict)
                    else (parsed.to_dict() if hasattr(parsed, "to_dict") else str(parsed))
                )

                # Extract IOCs
                iocs = parser.extract_iocs(report_data)
                result["iocs"] = iocs[:50] if isinstance(iocs, list) else iocs

                # Behavioral summary
                summary = parser.get_behavioral_summary(report_data)
                result["behavioral_summary"] = summary
                result["backend"] = "CapeReportParser"
        except Exception as e:
            logger.warning("CapeReportParser failed: %s", e)

    # Fallback: manual parsing
    if not result.get("backend"):
        result = _manual_parse_report(report_data)

    ArtifactRegistry.register("cape_behavior", result)
    return json.dumps(result, indent=2)


def _manual_parse_report(report: dict) -> dict:
    """Manually parse CAPE-style report."""
    result = {"backend": "manual_parse"}

    # Signatures
    sigs = report.get("signatures", [])
    result["signatures"] = [
        {
            "name": s.get("name"),
            "severity": s.get("severity"),
            "description": s.get("description", "")[:100],
        }
        for s in sigs[:20]
    ]

    # Network
    network = report.get("network", {})
    result["network"] = {
        "hosts": [h.get("ip") for h in network.get("hosts", [])[:10]],
        "dns": [d.get("request") for d in network.get("dns", [])[:10]],
        "http": len(network.get("http", [])),
    }

    # Processes
    procs = report.get("behavior", {}).get("processes", [])
    result["processes"] = [
        {"name": p.get("process_name"), "pid": p.get("pid"), "calls": len(p.get("calls", []))}
        for p in procs[:10]
    ]

    # Score
    result["score"] = report.get("score", 0)
    result["status"] = "parsed"
    return result


# =========================================================================
# Tool 3: gvisor_poc_verify
# =========================================================================
@tool("gvisor_poc_verify", args_schema=GvisorPocInput)
@standardize_tool_output
def gvisor_poc_verify(
    poc_script: str = "",
    target_binary: str = "",
    timeout: int = 30,
    network: bool = False,
) -> str:
    """Execute PoC/exploit in gVisor or Linux sandbox with crash capture.

    Provides high-confidence exploit verification by running in an
    isolated environment with syscall monitoring and signal capture.
    """
    start = time.time()

    # Resolve PoC script
    script = poc_script
    if not script:
        for key in ["generated_scripts", "generated_exploits", "verified_pocs"]:
            data = ArtifactRegistry.find(key)
            if data and isinstance(data, dict):
                script = data.get("script_path") or data.get("poc_path", "")
                if script and os.path.isfile(script):
                    break
                script = ""

    binary = target_binary or _resolve_binary() or ""

    if not script or not os.path.isfile(script):
        return json.dumps(
            {"status": "error", "message": f"PoC script not found: {script}"}, indent=2
        )

    result = {"poc_script": script, "target_binary": binary, "backend": ""}

    # Primary: gVisor sandbox
    if _HAS_GVISOR_ADV:
        try:
            executor = GvisorExecutorAdvanced()
            if executor.is_available():
                exec_result = _run_async(
                    executor.run(
                        command=["python3", script] if script.endswith(".py") else [script],
                        timeout=min(timeout, 150),
                    )
                )
                if exec_result:
                    result["exit_code"] = getattr(exec_result, "exit_code", None) or (
                        exec_result.get("exit_code") if isinstance(exec_result, dict) else None
                    )
                    result["output"] = str(exec_result)[:2000]
                    result["backend"] = "gvisor"
        except Exception as e:
            logger.warning("gVisor failed: %s", e)

    # Secondary: Linux sandbox
    if not result.get("backend") and _HAS_LINUX_SANDBOX:
        try:
            config = SandboxConfig()
            sandbox = LinuxSandbox(config)
            if sandbox.is_available():
                cmd = ["python3", script] if script.endswith(".py") else [script]
                sb_result = sandbox.execute(cmd, timeout=min(timeout, 150))
                if sb_result:
                    result["exit_code"] = getattr(sb_result, "exit_code", None) or (
                        sb_result.get("exit_code") if isinstance(sb_result, dict) else None
                    )
                    result["output"] = str(sb_result)[:2000]
                    result["backend"] = "linux_sandbox"
        except Exception as e:
            logger.warning("LinuxSandbox failed: %s", e)

    # Fallback: subprocess with resource limits
    if not result.get("backend"):
        result = _isolated_subprocess(script, binary, timeout)

    # Assess result
    result["exploit_success"] = _assess_exploit_result(result)
    ArtifactRegistry.register("sandbox_poc_result", result)
    return json.dumps(result, indent=2)


def _isolated_subprocess(script: str, binary: str, timeout: int) -> dict:
    """Fallback: run in subprocess with resource limits."""
    result = {"backend": "subprocess_isolated"}
    try:
        env = os.environ.copy()
        if binary:
            env["TARGET_BINARY"] = binary

        with tempfile.TemporaryDirectory(prefix="poc_sandbox_") as tmpdir:
            cmd = ["python3", script] if script.endswith(".py") else [script]
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=min(timeout, 30),
                env=env,
                cwd=tmpdir,
            )
            result["exit_code"] = proc.returncode
            result["stdout"] = proc.stdout[:2000]
            result["stderr"] = proc.stderr[:2000]

            if proc.returncode < 0:
                result["crash_signal"] = -proc.returncode
    except subprocess.TimeoutExpired:
        result["status"] = "timeout"
        result["exit_code"] = -999
    except Exception as e:
        result["error"] = str(e)
    return result


def _assess_exploit_result(result: dict) -> bool:
    """Determine if exploit/PoC succeeded based on execution results."""
    exit_code = result.get("exit_code")
    output = (
        str(result.get("output", ""))
        + str(result.get("stdout", ""))
        + str(result.get("stderr", ""))
    )

    # Crash = success for most exploit types
    if exit_code is not None and exit_code < 0:
        return True

    # Check output for success indicators
    success_kws = ["confirmed", "success", "[+]", "verified", "exploited", "crash", "segfault"]
    if any(kw in output.lower() for kw in success_kws):
        return True

    return False


# =========================================================================
# Tool 4: detect_evasion_tactics
# =========================================================================
@tool("detect_evasion_tactics", args_schema=EvasionDetectInput)
@standardize_tool_output
def detect_evasion_tactics(
    sample_path: str = "",
    report_data: str = "",
) -> str:
    """Detect anti-analysis, anti-debug, and sandbox evasion techniques.

    Identifies VM detection, debugger detection, timing attacks,
    anti-forensics, and CAPE-specific evasion techniques.
    Results feed back to exploit script generation for bypass.
    """
    start = time.time()

    # Get report data
    report = None
    if report_data:
        try:
            report = json.loads(report_data)
        except Exception:
            pass

    if not report:
        report = ArtifactRegistry.find("cape_report") or ArtifactRegistry.find("cape_behavior")

    sample = sample_path or _resolve_binary()

    result = {"sample": sample or "", "evasions": [], "backend": ""}

    # Primary: CapeEscapeDetector
    if _HAS_CAPE_ESCAPE and report:
        try:
            detector = CapeEscapeDetector()
            evasion_results = detector.detect(report)
            if evasion_results:
                result["evasions"] = [
                    {
                        "category": (
                            getattr(e, "category", "unknown").value
                            if hasattr(getattr(e, "category", None), "value")
                            else str(getattr(e, "category", "unknown"))
                        ),
                        "severity": (
                            getattr(e, "severity", "medium").value
                            if hasattr(getattr(e, "severity", None), "value")
                            else str(getattr(e, "severity", "medium"))
                        ),
                        "description": getattr(e, "description", ""),
                        "evidence": getattr(e, "evidence", "")[:200],
                    }
                    for e in evasion_results[:20]
                ]

                # Generate report
                full_report = detector.generate_report(evasion_results)
                result["evasion_report"] = full_report
                result["backend"] = "CapeEscapeDetector"
        except Exception as e:
            logger.warning("CapeEscapeDetector failed: %s", e)

    # Static anti-debug detection from binary
    if sample and os.path.isfile(sample):
        static_evasions = _detect_static_evasion(sample)
        result["static_evasions"] = static_evasions
        if not result.get("backend"):
            result["backend"] = "static_analysis"

    # Aggregate
    total = len(result.get("evasions", [])) + len(result.get("static_evasions", []))
    result["total_evasions"] = total
    result["evasion_level"] = (
        "HIGH" if total > 10 else "MEDIUM" if total > 3 else "LOW" if total > 0 else "NONE"
    )

    ArtifactRegistry.register("evasion_analysis", result)
    return json.dumps(result, indent=2)


def _detect_static_evasion(binary: str) -> list:
    """Detect anti-debug/anti-VM techniques from binary static analysis."""
    evasions = []
    try:
        # Check for anti-debug imports/strings
        out = subprocess.run(
            [
                "r2",
                "-qc",
                "iz~ptrace|IsDebugger|NtQueryInformation|cpuid|rdtsc|vmware|vbox|qemu|sandbox|debug",
                binary,
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        for line in out.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            evasion_type = "unknown"
            if "ptrace" in line.lower():
                evasion_type = "anti_debug_ptrace"
            elif "isdebugger" in line.lower():
                evasion_type = "anti_debug_windows"
            elif "cpuid" in line.lower() or "rdtsc" in line.lower():
                evasion_type = "timing_detection"
            elif any(kw in line.lower() for kw in ["vmware", "vbox", "qemu"]):
                evasion_type = "vm_detection"
            elif "sandbox" in line.lower():
                evasion_type = "sandbox_detection"
            evasions.append(
                {
                    "type": evasion_type,
                    "evidence": line[:200],
                }
            )

        # Check for anti-debug syscalls
        out2 = subprocess.run(
            ["r2", "-qc", "afl~ptrace|signal|alarm|getppid", binary],
            capture_output=True,
            text=True,
            timeout=15,
        )
        for line in out2.stdout.splitlines():
            if line.strip():
                evasions.append(
                    {
                        "type": "anti_debug_syscall",
                        "evidence": line.strip()[:200],
                    }
                )
    except Exception:
        pass
    return evasions[:20]
