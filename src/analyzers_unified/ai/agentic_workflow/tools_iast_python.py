#!/usr/bin/env python3
"""LangGraph tools for Python IAST MVP."""

from __future__ import annotations

import os
import runpy
import tempfile
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output
from src.analyzers_unified.iast.isolated_runner import run_isolated
from src.analyzers_unified.iast.python_agent import instrument_and_run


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


class IASTCodeInput(BaseModel):
    code: str = Field(description="Python source to execute under IAST instrumentation")
    timeout_note: Optional[str] = Field(default=None, description="unused placeholder")


class IASTFileInput(BaseModel):
    file_path: str = Field(description="Python file path to execute under IAST")


@tool("run_python_iast_code", args_schema=IASTCodeInput)
@standardize_tool_output
def run_python_iast_code(code: str, timeout_note: Optional[str] = None) -> Dict[str, Any]:
    """Execute Python code under IAST agent in an isolated child process.

    Target code runs in a subprocess with timeout, resource limits, and
    IAST hooks. The host process is not exposed to target code execution.
    Returns findings + execution_proof (pid, timestamp, command, duration).
    """
    if not code or not str(code).strip():
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": "code_required",
            "findings": [],
        }

    return run_isolated(code, timeout_sec=15, mem_limit_mb=128, cpu_limit_sec=10)


@tool("run_python_iast_file", args_schema=IASTFileInput)
@standardize_tool_output
def run_python_iast_file(file_path: str) -> Dict[str, Any]:
    """Execute a Python file under IAST MVP agent."""
    if not file_path or not os.path.isfile(file_path):
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"file_not_found: {file_path}",
            "findings": [],
        }

    def _runner() -> bool:
        runpy.run_path(file_path, run_name="__iast_target__")
        return True

    report = instrument_and_run(_runner)
    report["file_path"] = file_path
    return report
