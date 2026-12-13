#!/usr/bin/env python3
"""
Vulnerability lifecycle tools — wire Phase-25 VulnLifecycleManager into tool_registry.

Top1 gap: vuln_lifecycle.py implemented FSM/SLA but was not tools_*-discoverable,
so full_scan/SaaS could not open/transition vulns through a product path.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output
from src.analyzers_unified.ai.agentic_workflow.vuln_lifecycle import (
    VulnLifecycleManager,
    VulnSeverity,
    VulnStatus,
    create_manager,
)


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


# Process-local manager (tool calls share state within a worker process).
_MANAGER: Optional[VulnLifecycleManager] = None


def _mgr() -> VulnLifecycleManager:
    global _MANAGER
    if _MANAGER is None:
        _MANAGER = create_manager()
    return _MANAGER


def _reset_manager_for_tests() -> None:
    global _MANAGER
    _MANAGER = create_manager()


class CreateVulnInput(BaseModel):
    title: str = Field(description="Vulnerability title")
    severity: str = Field(default="medium", description="critical|high|medium|low|info")
    cwe: str = Field(default="", description="CWE id e.g. CWE-78")
    description: str = Field(default="", description="Details")
    source: str = Field(default="sentinel", description="Finder/tool source")
    file_path: str = Field(default="", description="Affected file")
    line: int = Field(default=0, description="Line number if known")


class TransitionVulnInput(BaseModel):
    vuln_id: str = Field(description="Vulnerability id")
    to_status: str = Field(
        description="Target status: confirmed|in_progress|fixed|verified|closed|wont_fix|false_positive|open"
    )
    actor: str = Field(default="system", description="Actor name")
    comment: str = Field(default="", description="Transition comment")


class ListVulnsInput(BaseModel):
    status: Optional[str] = Field(default=None, description="Optional status filter")
    severity: Optional[str] = Field(default=None, description="Optional severity filter")


def _parse_severity(value: str) -> VulnSeverity:
    v = (value or "medium").lower().strip()
    try:
        return VulnSeverity(v)
    except Exception:
        return VulnSeverity.MEDIUM


def _parse_status(value: str) -> VulnStatus:
    v = (value or "").lower().strip()
    return VulnStatus(v)


@tool("create_vuln_record", args_schema=CreateVulnInput)
@standardize_tool_output
def create_vuln_record(
    title: str,
    severity: str = "medium",
    cwe: str = "",
    description: str = "",
    source: str = "sentinel",
    file_path: str = "",
    line: int = 0,
) -> Dict[str, Any]:
    """Create a vulnerability lifecycle record (OPEN) with SLA."""
    if not title or not str(title).strip():
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": "title_required",
        }
    try:
        meta = {
            "cwe": cwe or "",
            "source": source or "sentinel",
            "file_path": file_path or "",
            "line": int(line or 0),
        }
        rec = _mgr().create(
            title=title.strip(),
            severity=_parse_severity(severity),
            description=description or "",
            metadata=meta,
            tags=[source] if source else None,
            component=file_path or "",
        )
        d = rec.to_dict() if hasattr(rec, "to_dict") else dict(rec.__dict__)
        return {
            "success": True,
            "backend_status": "real",
            "vuln": d,
            "vuln_id": d.get("vuln_id") or getattr(rec, "vuln_id", None) or d.get("id"),
        }
    except Exception as e:
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
        }


@tool("transition_vuln_status", args_schema=TransitionVulnInput)
@standardize_tool_output
def transition_vuln_status(
    vuln_id: str,
    to_status: str,
    actor: str = "system",
    comment: str = "",
) -> Dict[str, Any]:
    """Transition vulnerability through FSM (invalid transitions fail closed)."""
    if not vuln_id:
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": "vuln_id_required",
        }
    try:
        target = _parse_status(to_status)
    except Exception:
        return {
            "success": False,
            "backend_status": "real",
            "error": f"invalid_status: {to_status}",
        }
    try:
        rec = _mgr().transition(
            vuln_id,
            target,
            actor=actor,
            comment=comment,
        )
        d = rec.to_dict() if hasattr(rec, "to_dict") else dict(rec.__dict__)
        return {
            "success": True,
            "backend_status": "real",
            "vuln": d,
            "vuln_id": vuln_id,
            "status": d.get("status"),
        }
    except Exception as e:
        return {
            "success": False,
            "backend_status": "real",
            "error": str(e)[:500],
            "vuln_id": vuln_id,
        }


@tool("list_vuln_records", args_schema=ListVulnsInput)
@standardize_tool_output
def list_vuln_records(
    status: Optional[str] = None,
    severity: Optional[str] = None,
) -> Dict[str, Any]:
    """List vulnerability lifecycle records, optional status/severity filters."""
    try:
        st = None
        sev = None
        if status:
            try:
                st = _parse_status(status)
            except Exception:
                return {
                    "success": False,
                    "backend_status": "real",
                    "error": f"invalid_status_filter: {status}",
                    "vulns": [],
                }
        if severity:
            sev = _parse_severity(severity)
        records = _mgr().list_all(status=st, severity=sev)
        out: List[Dict[str, Any]] = []
        for r in records:
            d = r.to_dict() if hasattr(r, "to_dict") else dict(r.__dict__)
            out.append(d)
        breached = []
        try:
            breached = [
                (x.to_dict() if hasattr(x, "to_dict") else dict(x.__dict__))
                for x in _mgr().get_sla_breached()
            ]
        except Exception:
            breached = []
        return {
            "success": True,
            "backend_status": "real",
            "count": len(out),
            "vulns": out,
            "sla_breached_count": len(breached),
            "statistics": _mgr().get_statistics() if hasattr(_mgr(), "get_statistics") else {},
        }
    except Exception as e:
        return {
            "success": False,
            "backend_status": "unavailable",
            "error": str(e)[:500],
            "vulns": [],
        }


class IngestFindingsInput(BaseModel):
    findings: List[Dict[str, Any]] = Field(
        default_factory=list, description="Unified finding dicts"
    )
    source: str = Field(default="tool", description="Ingest source tag")
    auto_confirm_submit_worthy: bool = Field(default=True)


@tool("ingest_findings_to_lifecycle", args_schema=IngestFindingsInput)
@standardize_tool_output
def ingest_findings_to_lifecycle(
    findings: Optional[List[Dict[str, Any]]] = None,
    source: str = "tool",
    auto_confirm_submit_worthy: bool = True,
) -> Dict[str, Any]:
    """Bulk-ingest finding dicts into the process-local vuln lifecycle manager."""
    from src.analyzers_unified.ai.agentic_workflow.vuln_lifecycle import ingest_unified_findings

    out = ingest_unified_findings(
        findings or [],
        manager=_mgr(),
        source=source or "tool",
        auto_confirm_submit_worthy=bool(auto_confirm_submit_worthy),
    )
    # strip manager object
    return {
        "success": out.get("success"),
        "backend_status": out.get("backend_status"),
        "created_count": out.get("created_count"),
        "skipped_false_positive": out.get("skipped_false_positive"),
        "auto_confirmed": out.get("auto_confirmed"),
        "statistics": out.get("statistics"),
        "vulns": out.get("vulns"),
    }
