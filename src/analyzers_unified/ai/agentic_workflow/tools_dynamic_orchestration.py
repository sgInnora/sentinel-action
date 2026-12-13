#!/usr/bin/env python3
"""
Dynamic Analysis Orchestration Tools (Phase 15, M33)
=====================================================

4 tools for AI-enhanced dynamic analysis orchestration:
  - orchestrate_ai_dynamic_analysis: AI-driven dynamic analysis with Frida+LLM loop
  - orchestrate_dynamic_pipeline: Multi-stage dynamic analysis pipeline
  - monitor_runtime_unified: Unified network+memory+filesystem monitoring
  - generate_adaptive_hooks: AI-powered adaptive Frida hook generation

Backends:
  - IntegratedAIDynamicAnalyzer (core/integrated_ai_dynamic_analyzer.py)
  - DynamicAnalysisOrchestrator (core/dynamic_analysis/dynamic_orchestrator.py)
  - EnhancedNetworkMonitor + EnhancedMemoryMonitor + EnhancedFilesystemMonitor
  - AdaptiveHookGenerator (pipeline/adaptive_hook_generator.py)
"""

import asyncio
import json
import logging
import os
import subprocess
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
try:
    from src.analyzers_unified.core.integrated_ai_dynamic_analyzer import (
        IntegratedAIDynamicAnalyzer,
    )

    _HAS_AI_DYNAMIC = True
except Exception:
    _HAS_AI_DYNAMIC = False

try:
    from src.analyzers_unified.core.dynamic_analysis.dynamic_orchestrator import (
        DynamicAnalysisOrchestrator,
    )

    _HAS_DYNAMIC_ORCH = True
except Exception:
    _HAS_DYNAMIC_ORCH = False

try:
    from src.analyzers_unified.core.dynamic_analysis.enhanced_network_monitor import (
        EnhancedNetworkMonitor,
    )

    _HAS_NET_MONITOR = True
except Exception:
    _HAS_NET_MONITOR = False

try:
    from src.analyzers_unified.core.dynamic_analysis.enhanced_memory_monitor import (
        EnhancedMemoryMonitor,
    )

    _HAS_MEM_MONITOR = True
except Exception:
    _HAS_MEM_MONITOR = False

try:
    from src.analyzers_unified.core.dynamic_analysis.enhanced_filesystem_monitor import (
        EnhancedFilesystemMonitor,
    )

    _HAS_FS_MONITOR = True
except Exception:
    _HAS_FS_MONITOR = False

try:
    from src.analyzers_unified.pipeline.adaptive_hook_generator import AdaptiveHookGenerator

    _HAS_ADAPTIVE_HOOK = True
except Exception:
    _HAS_ADAPTIVE_HOOK = False


# ===================================================================
# Input Schemas
# ===================================================================


class AIDynamicInput(BaseModel):
    binary_path: str = Field(description="Path to binary/APK for dynamic analysis")
    analysis_options: Dict[str, Any] = Field(
        default_factory=dict,
        description="Options: frida_scripts, llm_iterations, hook_targets, timeout",
    )
    max_iterations: int = Field(default=5, ge=1, le=20, description="Max AI-driven iterations")


class DynamicPipelineInput(BaseModel):
    binary_path: str = Field(description="Path to binary/APK")
    device_serial: str = Field(default="emulator-5554", description="Android device serial")
    stages: List[str] = Field(
        default_factory=lambda: ["install", "launch", "instrument", "collect", "analyze"],
        description="Pipeline stages to execute",
    )
    timeout_seconds: int = Field(default=300, ge=30, le=1800, description="Total pipeline timeout")


class UnifiedMonitorInput(BaseModel):
    device_serial: str = Field(default="emulator-5554", description="Android device serial")
    package_name: str = Field(default="", description="Target package name")
    monitor_types: List[str] = Field(
        default_factory=lambda: ["network", "memory", "filesystem"],
        description="Monitor types: network, memory, filesystem",
    )
    duration_seconds: int = Field(default=60, ge=10, le=600, description="Monitoring duration")
    config: Dict[str, Any] = Field(default_factory=dict, description="Per-monitor config overrides")


class AdaptiveHookInput(BaseModel):
    binary_path: str = Field(description="Path to binary/APK")
    target_functions: List[str] = Field(
        default_factory=list, description="Specific function names to hook (empty = auto-detect)"
    )
    hook_categories: List[str] = Field(
        default_factory=lambda: ["crypto", "network", "storage", "auth"],
        description="Hook categories: crypto, network, storage, auth, ipc, reflection",
    )
    platform: str = Field(default="android", description="Platform: android, ios, linux")


# ===================================================================
# Tool 1: AI-Enhanced Dynamic Analysis
# ===================================================================


@tool(args_schema=AIDynamicInput)
@standardize_tool_output
def orchestrate_ai_dynamic_analysis(
    binary_path: str,
    analysis_options: Dict[str, Any] = None,
    max_iterations: int = 5,
    state: Any = None,
) -> Dict[str, Any]:
    """AI-driven dynamic analysis with Frida+LLM iterative loop.
    Combines IntegratedAIDynamicAnalyzer for closed-loop analysis:
    instrument → observe → LLM analyze → refine hooks → repeat."""
    start = time.time()
    results = {
        "tool": "orchestrate_ai_dynamic_analysis",
        "binary_path": binary_path,
        "ai_iterations": 0,
        "hooks_generated": 0,
        "findings": [],
        "runtime_behaviors": [],
        "backend_used": "none",
    }

    if analysis_options is None:
        analysis_options = {}
    analysis_options["max_iterations"] = max_iterations

    if _HAS_AI_DYNAMIC:
        try:
            analyzer = IntegratedAIDynamicAnalyzer(
                binary_path=binary_path,
                options=analysis_options,
            )
            loop = asyncio.new_event_loop()
            try:
                analysis_result = loop.run_until_complete(
                    asyncio.wait_for(analyzer.analyze(), timeout=min(max_iterations * 60, 180))
                )
            finally:
                loop.close()

            results["backend_used"] = "IntegratedAIDynamicAnalyzer"
            if isinstance(analysis_result, dict):
                results["ai_iterations"] = analysis_result.get("iterations", max_iterations)
                results["hooks_generated"] = len(analysis_result.get("hooks", []))
                results["findings"] = analysis_result.get("findings", [])
                results["runtime_behaviors"] = analysis_result.get("behaviors", [])
                results["coverage"] = analysis_result.get("coverage", {})
        except TimeoutError:
            results["error"] = "AI dynamic analysis timed out"
        except Exception as e:
            logger.warning("IntegratedAIDynamicAnalyzer failed: %s", e)
            results["error"] = str(e)
    else:
        # Fallback: basic Frida script execution
        results["backend_used"] = "frida_fallback"
        try:
            frida_script_dir = os.path.join(os.path.dirname(binary_path), "frida_scripts")
            if frida_script_dir and os.path.isdir(frida_script_dir):
                scripts = [f for f in os.listdir(frida_script_dir) if f.endswith(".js")]
                results["hooks_generated"] = len(scripts)
                results["note"] = f"Found {len(scripts)} pre-built Frida scripts (no AI iteration)"
            else:
                results["note"] = "No Frida scripts found; IntegratedAIDynamicAnalyzer unavailable"
        except Exception as e:
            results["error"] = str(e)

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("ai_dynamic_analysis", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 2: Dynamic Analysis Pipeline Orchestration
# ===================================================================


@tool(args_schema=DynamicPipelineInput)
@standardize_tool_output
def orchestrate_dynamic_pipeline(
    binary_path: str,
    device_serial: str = "emulator-5554",
    stages: List[str] = None,
    timeout_seconds: int = 300,
    state: Any = None,
) -> Dict[str, Any]:
    """Multi-stage dynamic analysis pipeline: install → launch → instrument → collect → analyze.
    Uses DynamicAnalysisOrchestrator for coordinated multi-tool execution."""
    start = time.time()
    exec_proofs: List[Dict[str, Any]] = []
    results = {
        "tool": "orchestrate_dynamic_pipeline",
        "binary_path": binary_path,
        "device": device_serial,
        "stages_completed": [],
        "stages_failed": [],
        "stage_results": {},
        "backend_used": "none",
    }

    if stages is None:
        stages = ["install", "launch", "instrument", "collect", "analyze"]

    if _HAS_DYNAMIC_ORCH:
        try:
            orchestrator = DynamicAnalysisOrchestrator(sdk_path=None)
            loop = asyncio.new_event_loop()
            try:
                loop.run_until_complete(orchestrator.initialize())
                loop.run_until_complete(
                    asyncio.wait_for(orchestrator.start(), timeout=timeout_seconds)
                )
            finally:
                loop.close()

            results["backend_used"] = "DynamicAnalysisOrchestrator"
            results["stages_completed"] = stages
        except TimeoutError:
            results["error"] = f"Pipeline timed out after {timeout_seconds}s"
        except Exception as e:
            logger.warning("DynamicAnalysisOrchestrator failed: %s", e)
            results["error"] = str(e)
    else:
        # Fallback: sequential adb/frida commands
        results["backend_used"] = "adb_fallback"
        for stage_name in stages:
            try:
                if stage_name == "install":
                    cmd = ["adb", "-s", device_serial, "install", "-r", binary_path]
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                    exec_proofs.append(
                        {
                            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "stage": stage_name,
                            "command": cmd,
                            "returncode": proc.returncode,
                        }
                    )
                    results["stage_results"][stage_name] = {
                        "success": proc.returncode == 0,
                        "output": proc.stdout[:500],
                    }
                elif stage_name == "launch":
                    # Extract package name from APK
                    aapt_cmd = ["aapt", "dump", "badging", binary_path]
                    proc = subprocess.run(aapt_cmd, capture_output=True, text=True, timeout=30)
                    exec_proofs.append(
                        {
                            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "stage": stage_name,
                            "command": aapt_cmd,
                            "returncode": proc.returncode,
                        }
                    )
                    import re

                    pkg_match = re.search(r"package:\s+name='([^']+)'", proc.stdout)
                    if pkg_match:
                        pkg = pkg_match.group(1)
                        launch_cmd = ["adb", "-s", device_serial, "shell", "monkey", "-p", pkg, "1"]
                        proc2 = subprocess.run(launch_cmd, capture_output=True, timeout=15)
                        exec_proofs.append(
                            {
                                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                "stage": stage_name,
                                "command": launch_cmd,
                                "returncode": proc2.returncode,
                            }
                        )
                        results["stage_results"][stage_name] = {"success": True, "package": pkg}
                else:
                    results["stage_results"][stage_name] = {
                        "success": False,
                        "note": "No orchestrator; skipped",
                    }
                results["stages_completed"].append(stage_name)
            except Exception as e:
                results["stages_failed"].append(stage_name)
                results["stage_results"][stage_name] = {"error": str(e)}

    results["elapsed_seconds"] = round(time.time() - start, 2)
    if exec_proofs:
        results["backend_status"] = "real"
        results["execution_proof"] = exec_proofs
    ArtifactRegistry.register("dynamic_pipeline", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 3: Unified Runtime Monitor (Network + Memory + Filesystem)
# ===================================================================


@tool(args_schema=UnifiedMonitorInput)
@standardize_tool_output
def monitor_runtime_unified(
    device_serial: str = "emulator-5554",
    package_name: str = "",
    monitor_types: List[str] = None,
    duration_seconds: int = 60,
    config: Dict[str, Any] = None,
    state: Any = None,
) -> Dict[str, Any]:
    """Unified runtime monitoring: network traffic + memory events + filesystem changes.
    Combines EnhancedNetworkMonitor, EnhancedMemoryMonitor, EnhancedFilesystemMonitor."""
    start = time.time()
    results = {
        "tool": "monitor_runtime_unified",
        "device": device_serial,
        "package": package_name,
        "monitors_active": [],
        "monitors_failed": [],
        "network_events": [],
        "memory_events": [],
        "filesystem_events": [],
        "alerts": [],
        "backend_used": [],
    }

    if monitor_types is None:
        monitor_types = ["network", "memory", "filesystem"]
    if config is None:
        config = {}

    loop = asyncio.new_event_loop()
    try:
        # Network Monitor
        if "network" in monitor_types:
            if _HAS_NET_MONITOR:
                try:
                    net_mon = EnhancedNetworkMonitor(
                        device_serial=device_serial,
                        config=config.get("network", {}),
                    )
                    started = loop.run_until_complete(
                        asyncio.wait_for(net_mon.start_monitoring(), timeout=30)
                    )
                    if started:
                        results["monitors_active"].append("network")
                        results["backend_used"].append("EnhancedNetworkMonitor")
                except Exception as e:
                    results["monitors_failed"].append(f"network: {e}")
            else:
                # Fallback: tcpdump
                try:
                    cmd = ["adb", "-s", device_serial, "shell", "tcpdump", "-c", "100", "-nn"]
                    proc = subprocess.run(
                        cmd, capture_output=True, text=True, timeout=min(duration_seconds, 30)
                    )
                    lines = proc.stdout.strip().split("\n") if proc.stdout else []
                    results["network_events"] = [{"raw": l} for l in lines[:50]]
                    results["monitors_active"].append("network(tcpdump)")
                    results["backend_used"].append("tcpdump_fallback")
                except Exception as e:
                    results["monitors_failed"].append(f"network_fallback: {e}")

        # Memory Monitor
        if "memory" in monitor_types:
            if _HAS_MEM_MONITOR:
                try:
                    mem_mon = EnhancedMemoryMonitor(
                        device_serial=device_serial,
                        config=config.get("memory", {}),
                    )
                    started = loop.run_until_complete(
                        asyncio.wait_for(mem_mon.start_monitoring(), timeout=30)
                    )
                    if started:
                        results["monitors_active"].append("memory")
                        results["backend_used"].append("EnhancedMemoryMonitor")
                except Exception as e:
                    results["monitors_failed"].append(f"memory: {e}")
            else:
                # Fallback: procfs memory maps
                try:
                    if package_name:
                        cmd = [
                            "adb",
                            "-s",
                            device_serial,
                            "shell",
                            "dumpsys",
                            "meminfo",
                            package_name,
                        ]
                        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                        results["memory_events"] = [{"meminfo": proc.stdout[:2000]}]
                        results["monitors_active"].append("memory(dumpsys)")
                        results["backend_used"].append("dumpsys_fallback")
                except Exception as e:
                    results["monitors_failed"].append(f"memory_fallback: {e}")

        # Filesystem Monitor
        if "filesystem" in monitor_types:
            if _HAS_FS_MONITOR:
                try:
                    fs_mon = EnhancedFilesystemMonitor(
                        device_serial=device_serial,
                        config=config.get("filesystem", {}),
                    )
                    started = loop.run_until_complete(
                        asyncio.wait_for(fs_mon.start_monitoring(), timeout=30)
                    )
                    if started:
                        results["monitors_active"].append("filesystem")
                        results["backend_used"].append("EnhancedFilesystemMonitor")
                except Exception as e:
                    results["monitors_failed"].append(f"filesystem: {e}")
            else:
                # Fallback: inotifywait or ls -ltR
                try:
                    if package_name:
                        data_dir = f"/data/data/{package_name}"
                        cmd = ["adb", "-s", device_serial, "shell", "ls", "-ltR", data_dir]
                        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                        lines = proc.stdout.strip().split("\n") if proc.stdout else []
                        results["filesystem_events"] = [{"listing": l} for l in lines[:100]]
                        results["monitors_active"].append("filesystem(ls)")
                        results["backend_used"].append("ls_fallback")
                except Exception as e:
                    results["monitors_failed"].append(f"fs_fallback: {e}")
    finally:
        loop.close()

    results["elapsed_seconds"] = round(time.time() - start, 2)
    results["total_events"] = (
        len(results["network_events"])
        + len(results["memory_events"])
        + len(results["filesystem_events"])
    )
    ArtifactRegistry.register("runtime_monitor", results)
    return json.dumps(results, indent=2)


# ===================================================================
# Tool 4: Adaptive Hook Generation
# ===================================================================


@tool(args_schema=AdaptiveHookInput)
@standardize_tool_output
def generate_adaptive_hooks(
    binary_path: str,
    target_functions: List[str] = None,
    hook_categories: List[str] = None,
    platform: str = "android",
    state: Any = None,
) -> Dict[str, Any]:
    """AI-powered adaptive Frida hook generation.
    Uses AdaptiveHookGenerator to auto-detect hookable functions and generate
    category-specific instrumentation scripts (crypto/network/storage/auth/ipc)."""
    start = time.time()
    results = {
        "tool": "generate_adaptive_hooks",
        "binary_path": binary_path,
        "platform": platform,
        "hooks_generated": 0,
        "hook_scripts": [],
        "categories_covered": [],
        "backend_used": "none",
    }

    if target_functions is None:
        target_functions = []
    if hook_categories is None:
        hook_categories = ["crypto", "network", "storage", "auth"]

    if _HAS_ADAPTIVE_HOOK:
        try:
            generator = AdaptiveHookGenerator()
            # Build a minimal PipelineContext-like object
            from types import SimpleNamespace

            context = SimpleNamespace()
            context.binary_path = binary_path
            context.target_functions = target_functions
            context.hook_categories = hook_categories
            context.platform = platform
            context.results = {}
            # cycle 26 修复: AdaptiveHookGenerator 内部经 getattr 调
            # context.get_high_value_targets()（dynamic_hook.py:104 模式）,
            # SimpleNamespace 无此方法导致 AttributeError → 补空实现
            context.get_high_value_targets = lambda: list(target_functions or [])

            hooks = generator.generate_hooks(context)
            results["backend_used"] = "AdaptiveHookGenerator"
            results["hooks_generated"] = len(hooks)
            results["hook_scripts"] = hooks[:20]  # Limit output size
            results["categories_covered"] = list(
                set(h.get("category", "unknown") for h in hooks if isinstance(h, dict))
            )
        except Exception as e:
            logger.warning("AdaptiveHookGenerator failed: %s", e)
            results["error"] = str(e)

    if results["backend_used"] == "none" or "error" in results:
        # Fallback: template-based hook generation
        results["backend_used"] = "template_fallback"
        hook_templates = {
            "crypto": [
                'Interceptor.attach(Module.findExportByName("libcrypto.so", "EVP_EncryptInit_ex"), { onEnter: function(args) { send({type:"crypto", func:"EVP_EncryptInit_ex", cipher: args[1].readPointer()}); }});',
                'Java.use("javax.crypto.Cipher").getInstance.overload("java.lang.String").implementation = function(algo) { send({type:"crypto_java", algo: algo}); return this.getInstance(algo); };',
            ],
            "network": [
                'Java.use("java.net.URL").openConnection.overload().implementation = function() { send({type:"network", url: this.toString()}); return this.openConnection(); };',
                'Interceptor.attach(Module.findExportByName(null, "connect"), { onEnter: function(args) { send({type:"connect", fd: args[0].toInt32()}); }});',
            ],
            "storage": [
                'Java.use("android.content.SharedPreferences$Editor").putString.implementation = function(key, val) { send({type:"storage", key:key, val:val}); return this.putString(key, val); };',
            ],
            "auth": [
                'Java.use("android.hardware.biometrics.BiometricPrompt").authenticate.overload().implementation = function() { send({type:"biometric_auth"}); return this.authenticate(); };',
            ],
        }
        for cat in hook_categories:
            if cat in hook_templates:
                for tmpl in hook_templates[cat]:
                    results["hook_scripts"].append({"category": cat, "script": tmpl})
                results["categories_covered"].append(cat)
        results["hooks_generated"] = len(results["hook_scripts"])
        results["note"] = "Template-based hooks (no AI adaptation)"

    results["elapsed_seconds"] = round(time.time() - start, 2)
    ArtifactRegistry.register("adaptive_hooks", results)
    return json.dumps(results, indent=2)
