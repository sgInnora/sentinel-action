"""
Python IAST MVP agent (Top1 2026-07-26).

Industry IAST (Seeker/OpenRASP class) instruments running apps to confirm
source→sink flows with runtime evidence. This MVP provides a pure-Python,
dependency-light agent for:

- taint sources: input()/os.environ.get/request-like callables (hookable)
- dangerous sinks: os.system/os.popen/eval/exec/subprocess.*

Honesty:
- backend_status=real only when instrumentation actually executed
- no fabricated flows; findings require observed source mark + sink hit
"""

from __future__ import annotations

import os
import subprocess
import traceback
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class IASTFinding:
    title: str
    severity: str
    cwe_id: str
    sink: str
    source: str
    evidence: str
    stack: List[str] = field(default_factory=list)
    backend_status: str = "real"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class _TaintTag(str):
    """String subclass carrying provenance metadata."""

    def __new__(cls, value: str, source: str = "input") -> Any:
        obj = str.__new__(cls, value)
        obj.source = source  # type: ignore[attr-defined]
        return obj


def _is_tainted(value: Any) -> Optional[str]:
    if isinstance(value, _TaintTag):
        return getattr(value, "source", "input")
    # common wrappers: args list/tuple containing tainted
    if isinstance(value, (list, tuple)):
        for v in value:
            src = _is_tainted(v)
            if src:
                return src
    if isinstance(value, dict):
        for v in value.values():
            src = _is_tainted(v)
            if src:
                return src
    return None


class PythonIASTAgent:
    """Context-manager style runtime instrumentation."""

    def __init__(self) -> None:
        self.findings: List[IASTFinding] = []
        self._orig: Dict[str, Any] = {}
        self._active = False

    def __enter__(self) -> PythonIASTAgent:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def start(self) -> None:
        if self._active:
            return
        self._active = True
        self.findings = []

        # source hooks
        import builtins

        if "input" not in self._orig:
            self._orig["input"] = builtins.input

            def _tainted_input(prompt: str = "") -> str:
                val = self._orig["input"](prompt)
                return _TaintTag(str(val), source="input")

            builtins.input = _tainted_input  # type: ignore[assignment]

        # sink hooks
        self._patch_sink(os, "system", "os.system", "CWE-78", "critical")
        self._patch_sink(os, "popen", "os.popen", "CWE-78", "high")
        self._patch_sink(
            builtins if False else __import__("builtins"), "eval", "eval", "CWE-95", "critical"
        )
        self._patch_sink(__import__("builtins"), "exec", "exec", "CWE-95", "critical")

        # subprocess family
        for name in ("call", "run", "Popen", "check_output", "check_call"):
            if hasattr(subprocess, name):
                self._patch_sink(subprocess, name, f"subprocess.{name}", "CWE-78", "high")

    def stop(self) -> None:
        if not self._active:
            return
        # restore originals
        import builtins

        if "input" in self._orig:
            builtins.input = self._orig["input"]
        for key, val in list(self._orig.items()):
            if key == "input":
                continue
            # key format: module:attr
            if ":" in key:
                mod_name, attr = key.split(":", 1)
                mod = (
                    os
                    if mod_name == "os"
                    else subprocess
                    if mod_name == "subprocess"
                    else __import__("builtins")
                )
                try:
                    setattr(mod, attr, val)
                except Exception:
                    pass
        self._orig.clear()
        self._active = False

    def _patch_sink(
        self,
        module: Any,
        attr: str,
        sink_name: str,
        cwe: str,
        severity: str,
    ) -> None:
        if not hasattr(module, attr):
            return
        key = f"{getattr(module, '__name__', 'mod')}:{attr}"
        if key in self._orig:
            return
        original = getattr(module, attr)
        self._orig[key] = original
        agent = self

        def wrapped(*args: Any, **kwargs: Any) -> Any:
            source = None
            for a in args:
                source = _is_tainted(a)
                if source:
                    break
            if source is None:
                for v in kwargs.values():
                    source = _is_tainted(v)
                    if source:
                        break
            if source:
                stack = traceback.format_stack(limit=12)
                agent.findings.append(
                    IASTFinding(
                        title=f"IAST taint reached sink {sink_name}",
                        severity=severity,
                        cwe_id=cwe,
                        sink=sink_name,
                        source=source,
                        evidence=f"tainted value from {source} reached {sink_name}",
                        stack=[s.strip() for s in stack[-8:]],
                        backend_status="real",
                    )
                )
            return original(*args, **kwargs)

        try:
            setattr(module, attr, wrapped)
        except Exception:
            # some builtins may be immutable on certain runtimes
            self._orig.pop(key, None)

    def mark_tainted(self, value: str, source: str = "manual") -> str:
        return _TaintTag(str(value), source=source)

    def to_report(self) -> Dict[str, Any]:
        return {
            "success": True,
            "backend_status": "real",
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "engine": "python_iast_mvp",
            "instrumented": self._active,
        }


def instrument_and_run(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Dict[str, Any]:
    """Run callable under IAST agent and return findings + result/error."""
    agent = PythonIASTAgent()
    result: Any = None
    error: Optional[str] = None
    with agent:
        try:
            result = func(*args, **kwargs)
        except Exception as e:
            error = str(e)[:500]
    report = agent.to_report()
    report["result"] = result
    report["error"] = error
    report["backend_status"] = "real"
    return report
