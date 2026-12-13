#!/usr/bin/env python3
"""Account security tools — wire AccountSecurityTester into tool_registry/full_scan.

Honesty:
- backend_status=real on successful static string-pattern analysis of existing file
- backend_status=unavailable when missing path / import failure
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool
except ImportError:  # pragma: no cover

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


class AccountSecurityBinaryInput(BaseModel):
    binary_path: str = Field(description="Binary/APK path to test for account-security issues")
    use_cache: bool = Field(default=True, description="Use in-process cache")


class AccountSecurityApkInput(BaseModel):
    apk_path: str = Field(description="APK path for mass-scan signature")
    use_cache: bool = Field(default=True, description="Use in-process cache")


def _finding_dicts(result: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for f in getattr(result, "findings", []) or []:
        sev = getattr(getattr(f, "severity", None), "name", None) or str(
            getattr(f, "severity", "INFO")
        )
        severity = {
            "CRITICAL": "critical",
            "HIGH": "high",
            "MEDIUM": "medium",
            "LOW": "low",
            "INFO": "info",
        }.get(str(sev).upper(), "info")
        out.append(
            {
                "title": getattr(f, "title", "account_security_finding"),
                "severity": severity,
                "type": str(getattr(getattr(f, "vuln_type", None), "name", "ACCOUNT_SECURITY")),
                "evidence": getattr(f, "evidence", "") or getattr(f, "description", ""),
                "location": getattr(f, "location", ""),
                "remediation": getattr(f, "remediation", ""),
                "confidence": getattr(f, "confidence", 0.0),
            }
        )
    return out


def _run(path: str, use_cache: bool = True) -> Dict[str, Any]:
    if not path or not os.path.isfile(path):
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"file_not_found: {path}",
            "findings": [],
            "finding_count": 0,
        }
    try:
        from src.analyzers_unified.account_security import AccountSecurityTester
    except Exception as e:  # pragma: no cover
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": f"analyzer_import_failed: {e}",
            "findings": [],
            "finding_count": 0,
        }
    try:
        tester = AccountSecurityTester()
        result = tester.test(str(path), use_cache=use_cache)
        data = result.to_dict() if hasattr(result, "to_dict") else {}
        findings = _finding_dicts(result)
        data.update(
            {
                "success": True,
                "backend_status": "real",
                "mode": "string_pattern_static",
                "binary_path": str(Path(path).resolve()),
                "findings": findings,
                "finding_count": len(findings),
            }
        )
        return data
    except Exception as e:
        logger.exception("account security test failed")
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "findings": [],
            "finding_count": 0,
            "binary_path": path,
        }


@tool("test_account_security", args_schema=AccountSecurityBinaryInput)
@standardize_tool_output
def test_account_security(binary_path: str, use_cache: bool = True) -> Dict[str, Any]:
    """Static account-security testing for tokens/credentials/session patterns."""
    return _run(binary_path, use_cache=use_cache)


@tool("test_apk_account_security", args_schema=AccountSecurityApkInput)
@standardize_tool_output
def test_apk_account_security(apk_path: str, use_cache: bool = True) -> Dict[str, Any]:
    """APK mass-scan entry for account-security testing."""
    return _run(apk_path, use_cache=use_cache)
