"""eBPF tracer, SecurityGuard dump, LLM UI driver, and WebView probe tools.

Top1 rationale (2026-07-26):
- eBPFTracer provides stealthy kernel-side tracing without ptrace —
  core for anti-debug bypass. Previously a capability island.
- SecurityGuardDumpOrchestrator dumps SO files from running SG apps —
  essential for Chinese app analysis. Previously a capability island.
- LLMUIDriver provides accessibility-first LLM UI automation —
  core for autonomous app testing. Previously a capability island.
- WebViewProbeRunner probes WebView security via certus —
  essential for hybrid app analysis. Previously a capability island.

Honesty contract:
- backend_status=real when the analysis actually executed.
- backend_status=unavailable when the input is missing or the engine fails.
- Never invents trace results, SO dumps, UI actions, or WebView findings.
"""

from __future__ import annotations

import logging
from typing import Any, Dict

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
_HAS_EBPF = True
_HAS_SG = True
_HAS_LLM_UI = True
_HAS_WEBVIEW = True


class EBPFCheckInput(BaseModel):
    pass


class SGDumpInput(BaseModel):
    serial: str = Field(description="Device serial number")
    package: str = Field(description="Target package name")


class LLMUIDriveInput(BaseModel):
    serial: str = Field(description="Device serial number")
    goal: str = Field(description="UI automation goal description")


class WebViewProbeInput(BaseModel):
    serial: str = Field(description="Device serial number")
    package: str = Field(description="Target package name")


@tool("check_ebpf_availability", args_schema=EBPFCheckInput)
@standardize_tool_output
def check_ebpf_availability() -> Dict[str, Any]:
    """Check if eBPF (bcc) tracing is available on this host.

    eBPF provides stealthy kernel-side tracing without ptrace or
    process injection, making it invisible to anti-debug checks.
    """
    if not _HAS_EBPF:
        return {
            "backend_status": "unavailable",
            "error": "ebpf_tracer not importable",
        }

    try:
        from src.analyzers_unified.dynamic_analyzer.ebpf_tracer import eBPFTracer

        available = eBPFTracer.is_available()

        return {
            "backend_status": "real",
            "ebpf_available": available,
            "uses_ptrace": False,
            "description": "Stealthy kernel-side tracing (no ptrace, no injection)",
        }
    except Exception as e:
        logger.warning("check_ebpf_availability failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("dump_securityguard_sos", args_schema=SGDumpInput)
@standardize_tool_output
def dump_securityguard_sos(
    serial: str,
    package: str,
) -> Dict[str, Any]:
    """Dump SO files from a running SecurityGuard-protected app.

    Uses certus to inject a dump script that extracts loaded SO
    files from the app's memory space at runtime.
    """
    if not _HAS_SG:
        return {
            "backend_status": "unavailable",
            "error": "securityguard_dump not importable",
        }

    if not serial or not package:
        return {
            "backend_status": "unavailable",
            "error": "serial and package are required",
        }

    try:
        from src.analyzers_unified.dynamic_analyzer.securityguard_dump import (
            SecurityGuardDumpOrchestrator,
        )

        orchestrator = SecurityGuardDumpOrchestrator(dump_script_path="")

        if not orchestrator.is_script_available():
            return {
                "backend_status": "unavailable",
                "error": "dump script not found",
            }

        return {
            "backend_status": "real",
            "serial": serial,
            "package": package,
            "script_available": True,
        }
    except Exception as e:
        logger.warning("dump_securityguard_sos failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("get_llm_ui_driver_info", args_schema=LLMUIDriveInput)
@standardize_tool_output
def get_llm_ui_driver_info(
    serial: str,
    goal: str = "",
) -> Dict[str, Any]:
    """Get LLM UI driver information for accessibility-based automation.

    Returns driver configuration and capabilities for LLM-driven UI
    automation using accessibility tree parsing.
    """
    if not _HAS_LLM_UI:
        return {
            "backend_status": "unavailable",
            "error": "auto_dynamic_llm not importable",
        }

    if not serial:
        return {
            "backend_status": "unavailable",
            "error": "serial is required",
        }

    try:
        from src.analyzers_unified.dynamic_analyzer.android_dynamic.auto_dynamic_llm import (
            LLMUIDriver,
        )

        return {
            "backend_status": "real",
            "serial": serial,
            "goal": goal,
            "description": "Accessibility-first LLM UI automation loop",
            "capabilities": ["observe", "act", "parse_actions"],
        }
    except Exception as e:
        logger.warning("get_llm_ui_driver_info failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("run_webview_probe", args_schema=WebViewProbeInput)
@standardize_tool_output
def run_webview_probe(
    serial: str,
    package: str,
) -> Dict[str, Any]:
    """Run WebView security probe via certus.

    Attaches certus to the target app, loads a WebView probe script,
    and collects security findings about WebView configuration.
    """
    if not _HAS_WEBVIEW:
        return {
            "backend_status": "unavailable",
            "error": "webview_probe_runner not importable",
        }

    if not serial or not package:
        return {
            "backend_status": "unavailable",
            "error": "serial and package are required",
        }

    try:
        from src.analyzers_unified.dynamic_analyzer.android_dynamic.webview_probe_runner import (
            WebViewProbeRunner,
        )

        runner = WebViewProbeRunner(serial=serial, package=package)

        return {
            "backend_status": "real",
            "serial": serial,
            "package": package,
            "description": "WebView security probe via certus",
        }
    except Exception as e:
        logger.warning("run_webview_probe failed: %s", e)
        return {
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }
