"""
Case Manager — 案例管理
========================

借鉴: reverse-skill 案例初始化与授权门控理念
目标: 将每次分析包装为案例，有ID/授权范围/生命周期/归档
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class CaseStatus(StrEnum):
    INITIALIZED = "initialized"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    ARCHIVED = "archived"
    CANCELLED = "cancelled"


class CaseScope(StrEnum):
    READ_ONLY = "read_only"
    ANALYSIS = "analysis"
    DYNAMIC = "dynamic"
    EXPLOIT = "exploit"
    FULL = "full"


@dataclass
class AuthorizationScope:
    scope: CaseScope
    allowed_formats: list[str] = field(default_factory=list)
    allowed_tools: list[str] = field(default_factory=list)
    max_duration_sec: int = 3600
    tenant_id: str = ""
    user_id: str = ""
    expires_at: str = ""

    def is_expired(self) -> bool:
        if not self.expires_at:
            return False
        return datetime.fromisoformat(self.expires_at) < datetime.now(UTC)

    def allows_format(self, fmt: str) -> bool:
        if not self.allowed_formats:
            return True
        return fmt.lower() in [f.lower() for f in self.allowed_formats]

    def allows_tool(self, tool: str) -> bool:
        if not self.allowed_tools:
            return True
        return tool in self.allowed_tools


@dataclass
class CaseEvent:
    timestamp: str
    event: str
    details: str = ""
    actor: str = ""


@dataclass
class Case:
    case_id: str
    title: str
    description: str
    scope: AuthorizationScope
    status: CaseStatus = CaseStatus.INITIALIZED
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    started_at: str = ""
    completed_at: str = ""
    sample_path: str = ""
    sample_hash: str = ""
    format: str = ""
    findings_count: int = 0
    events: list[CaseEvent] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def add_event(self, event: str, details: str = "", actor: str = "") -> None:
        self.events.append(
            CaseEvent(
                timestamp=datetime.now(UTC).isoformat(),
                event=event,
                details=details,
                actor=actor,
            )
        )
        self.updated_at = datetime.now(UTC).isoformat()


class CaseManager:
    """案例管理器"""

    def __init__(self) -> None:
        self.cases: dict[str, Case] = {}

    def create_case(
        self,
        title: str,
        description: str,
        scope: AuthorizationScope,
        sample_path: str = "",
        sample_hash: str = "",
        format: str = "",
    ) -> Case:
        """创建案例"""
        case_id = f"CASE-{uuid.uuid4().hex[:12].upper()}"
        case = Case(
            case_id=case_id,
            title=title,
            description=description,
            scope=scope,
            sample_path=sample_path,
            sample_hash=sample_hash,
            format=format,
        )
        case.add_event("case_created", f"Case {case_id} created", scope.user_id)
        self.cases[case_id] = case
        logger.info(f"Case created: {case_id}")
        return case

    def get_case(self, case_id: str) -> Case | None:
        return self.cases.get(case_id)

    def authorize(self, case_id: str) -> bool:
        """授权案例"""
        case = self.cases.get(case_id)
        if not case:
            return False
        if case.scope.is_expired():
            case.add_event("authorization_failed", "Scope expired")
            return False
        case.status = CaseStatus.AUTHORIZED
        case.add_event("case_authorized", f"Scope: {case.scope.scope.value}")
        return True

    def check_authorization(self, case_id: str, format: str = "", tool: str = "") -> bool:
        """检查授权"""
        case = self.cases.get(case_id)
        if not case:
            return False
        if case.status not in (CaseStatus.AUTHORIZED, CaseStatus.RUNNING):
            return False
        if case.scope.is_expired():
            return False
        if format and not case.scope.allows_format(format):
            return False
        if tool and not case.scope.allows_tool(tool):
            return False
        return True

    def start(self, case_id: str) -> bool:
        """开始案例"""
        case = self.cases.get(case_id)
        if not case or case.status != CaseStatus.AUTHORIZED:
            return False
        case.status = CaseStatus.RUNNING
        case.started_at = datetime.now(UTC).isoformat()
        case.add_event("case_started")
        return True

    def complete(self, case_id: str, findings_count: int = 0) -> bool:
        """完成案例"""
        case = self.cases.get(case_id)
        if not case or case.status != CaseStatus.RUNNING:
            return False
        case.status = CaseStatus.COMPLETED
        case.completed_at = datetime.now(UTC).isoformat()
        case.findings_count = findings_count
        case.add_event("case_completed", f"Findings: {findings_count}")
        return True

    def fail(self, case_id: str, error: str = "") -> bool:
        """标记案例失败"""
        case = self.cases.get(case_id)
        if not case:
            return False
        case.status = CaseStatus.FAILED
        case.add_event("case_failed", error)
        return True

    def cancel(self, case_id: str) -> bool:
        """取消案例"""
        case = self.cases.get(case_id)
        if not case:
            return False
        case.status = CaseStatus.CANCELLED
        case.add_event("case_cancelled")
        return True

    def archive(self, case_id: str) -> bool:
        """归档案例"""
        case = self.cases.get(case_id)
        if not case:
            return False
        case.status = CaseStatus.ARCHIVED
        case.add_event("case_archived")
        return True

    def list_cases(
        self,
        status: CaseStatus | None = None,
        tenant_id: str = "",
    ) -> list[Case]:
        """列出案例"""
        cases = list(self.cases.values())
        if status:
            cases = [c for c in cases if c.status == status]
        if tenant_id:
            cases = [c for c in cases if c.scope.tenant_id == tenant_id]
        return cases

    def to_dict(self, case: Case) -> dict:
        return {
            "case_id": case.case_id,
            "title": case.title,
            "description": case.description,
            "status": case.status.value,
            "scope": case.scope.scope.value,
            "tenant_id": case.scope.tenant_id,
            "user_id": case.scope.user_id,
            "created_at": case.created_at,
            "started_at": case.started_at,
            "completed_at": case.completed_at,
            "sample_path": case.sample_path,
            "sample_hash": case.sample_hash,
            "format": case.format,
            "findings_count": case.findings_count,
            "events_count": len(case.events),
            "metadata": case.metadata,
        }
