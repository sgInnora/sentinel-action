"""
VulnLifecycleManager — Phase 25.2
漏洞全生命周期管理: 状态机 + SLA + 审计日志

CIC共识(4-LLM 15轮):
- 8状态有限状态机(FSM)
- SLA策略(CRITICAL=72h, HIGH=7d, MEDIUM=14d, LOW=30d)
- 完整审计日志链
- 与UnifiedFinding/VulnPrioritizer集成
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


# ============================================================
# 枚举
# ============================================================


class VulnStatus(StrEnum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    VERIFIED = "verified"
    CLOSED = "closed"
    WONT_FIX = "wont_fix"
    FALSE_POSITIVE = "false_positive"


class VulnSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TransitionAction(StrEnum):
    CONFIRM = "confirm"
    START_FIX = "start_fix"
    MARK_FIXED = "mark_fixed"
    VERIFY = "verify"
    CLOSE = "close"
    REOPEN = "reopen"
    MARK_FALSE_POSITIVE = "mark_false_positive"
    MARK_WONT_FIX = "mark_wont_fix"


# ============================================================
# 状态机定义
# ============================================================

VALID_TRANSITIONS: Dict[VulnStatus, Set[VulnStatus]] = {
    VulnStatus.OPEN: {
        VulnStatus.CONFIRMED,
        VulnStatus.FALSE_POSITIVE,
        VulnStatus.WONT_FIX,
    },
    VulnStatus.CONFIRMED: {
        VulnStatus.IN_PROGRESS,
        VulnStatus.FALSE_POSITIVE,
        VulnStatus.WONT_FIX,
    },
    VulnStatus.IN_PROGRESS: {
        VulnStatus.FIXED,
        VulnStatus.WONT_FIX,
        VulnStatus.CONFIRMED,
    },
    VulnStatus.FIXED: {
        VulnStatus.VERIFIED,
        VulnStatus.IN_PROGRESS,
    },
    VulnStatus.VERIFIED: {
        VulnStatus.CLOSED,
        VulnStatus.IN_PROGRESS,
    },
    VulnStatus.CLOSED: {
        VulnStatus.IN_PROGRESS,
    },
    VulnStatus.WONT_FIX: set(),
    VulnStatus.FALSE_POSITIVE: set(),
}


# ============================================================
# SLA策略
# ============================================================

SLA_POLICY: Dict[VulnSeverity, timedelta] = {
    VulnSeverity.CRITICAL: timedelta(hours=72),
    VulnSeverity.HIGH: timedelta(days=7),
    VulnSeverity.MEDIUM: timedelta(days=14),
    VulnSeverity.LOW: timedelta(days=30),
    VulnSeverity.INFO: timedelta(days=90),
}


# ============================================================
# 数据模型
# ============================================================


@dataclass
class AuditEntry:
    timestamp: str = ""
    action: str = ""
    from_status: str = ""
    to_status: str = ""
    actor: str = ""
    comment: str = ""

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = datetime.now(UTC).isoformat(timespec="seconds")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "action": self.action,
            "from_status": self.from_status,
            "to_status": self.to_status,
            "actor": self.actor,
            "comment": self.comment,
        }


@dataclass
class VulnRecord:
    vuln_id: str = ""
    title: str = ""
    severity: VulnSeverity = VulnSeverity.MEDIUM
    status: VulnStatus = VulnStatus.OPEN
    cve_id: str = ""
    description: str = ""
    component: str = ""
    component_version: str = ""
    assignee: str = ""
    created_at: str = ""
    updated_at: str = ""
    sla_deadline: str = ""
    audit_trail: List[AuditEntry] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.vuln_id:
            self.vuln_id = f"VULN-{uuid.uuid4().hex[:8].upper()}"
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")
        if not self.updated_at:
            self.updated_at = self.created_at
        if not self.sla_deadline:
            self._compute_sla()

    def _compute_sla(self) -> None:
        sla_delta = SLA_POLICY.get(self.severity, timedelta(days=90))
        created = datetime.fromisoformat(self.created_at)
        self.sla_deadline = (created + sla_delta).isoformat(timespec="seconds")

    @property
    def is_terminal(self) -> bool:
        return self.status in (
            VulnStatus.WONT_FIX,
            VulnStatus.FALSE_POSITIVE,
            VulnStatus.CLOSED,
        )

    @property
    def is_sla_breached(self) -> bool:
        if self.is_terminal:
            return False
        now = datetime.now(UTC)
        deadline = datetime.fromisoformat(self.sla_deadline)
        if deadline.tzinfo is None:
            deadline = deadline.replace(tzinfo=UTC)
        return now > deadline

    @property
    def sla_remaining(self) -> timedelta:
        now = datetime.now(UTC)
        deadline = datetime.fromisoformat(self.sla_deadline)
        if deadline.tzinfo is None:
            deadline = deadline.replace(tzinfo=UTC)
        return deadline - now

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vuln_id": self.vuln_id,
            "title": self.title,
            "severity": self.severity.value,
            "status": self.status.value,
            "cve_id": self.cve_id,
            "description": self.description,
            "component": self.component,
            "component_version": self.component_version,
            "assignee": self.assignee,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "sla_deadline": self.sla_deadline,
            "audit_trail": [e.to_dict() for e in self.audit_trail],
            "tags": self.tags,
            "metadata": self.metadata,
        }

    @property
    def summary(self) -> str:
        return f"[{self.vuln_id}] {self.title} ({self.severity.value}/{self.status.value})"


# ============================================================
# VulnLifecycleManager
# ============================================================


class VulnLifecycleManager:
    """漏洞生命周期管理器"""

    def __init__(self) -> None:
        self._records: Dict[str, VulnRecord] = {}

    def create(
        self,
        title: str,
        severity: str | VulnSeverity = VulnSeverity.MEDIUM,
        cve_id: str = "",
        description: str = "",
        component: str = "",
        component_version: str = "",
        assignee: str = "",
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> VulnRecord:
        """创建漏洞记录"""
        if isinstance(severity, str):
            severity = VulnSeverity(severity.lower())
        record = VulnRecord(
            title=title,
            severity=severity,
            cve_id=cve_id,
            description=description,
            component=component,
            component_version=component_version,
            assignee=assignee,
            tags=tags or [],
            metadata=metadata or {},
        )
        record.audit_trail.append(
            AuditEntry(
                action="created",
                to_status=VulnStatus.OPEN.value,
                actor="system",
            )
        )
        self._records[record.vuln_id] = record
        return record

    def transition(
        self,
        vuln_id: str,
        new_status: str | VulnStatus,
        actor: str = "system",
        comment: str = "",
    ) -> VulnRecord:
        """状态转换 (with validation)"""
        record = self.get(vuln_id)
        if record is None:
            raise ValueError(f"Vuln {vuln_id} not found")

        if isinstance(new_status, str):
            new_status = VulnStatus(new_status.lower())

        allowed = VALID_TRANSITIONS.get(record.status, set())
        if new_status not in allowed:
            raise ValueError(
                f"Invalid transition: {record.status.value} → "
                f"{new_status.value}. "
                f"Allowed: {sorted(s.value for s in allowed)}"
            )

        old_status = record.status
        record.status = new_status
        record.updated_at = datetime.now(UTC).isoformat(timespec="seconds")
        record.audit_trail.append(
            AuditEntry(
                action="transition",
                from_status=old_status.value,
                to_status=new_status.value,
                actor=actor,
                comment=comment,
            )
        )
        return record

    def get(self, vuln_id: str) -> Optional[VulnRecord]:
        return self._records.get(vuln_id)

    def list_all(
        self,
        status: Optional[VulnStatus] = None,
        severity: Optional[VulnSeverity] = None,
    ) -> List[VulnRecord]:
        """列出漏洞 (可按状态/严重性过滤)"""
        records = list(self._records.values())
        if status is not None:
            records = [r for r in records if r.status == status]
        if severity is not None:
            records = [r for r in records if r.severity == severity]
        return records

    def get_sla_breached(self) -> List[VulnRecord]:
        """获取SLA超期漏洞"""
        return [r for r in self._records.values() if r.is_sla_breached]

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats: Dict[str, Any] = {
            "total": len(self._records),
            "by_status": {},
            "by_severity": {},
            "sla_breached": 0,
            "open_vulns": 0,
            "closed_vulns": 0,
        }
        for r in self._records.values():
            s_key = r.status.value
            stats["by_status"][s_key] = stats["by_status"].get(s_key, 0) + 1
            v_key = r.severity.value
            stats["by_severity"][v_key] = stats["by_severity"].get(v_key, 0) + 1
            if r.is_sla_breached:
                stats["sla_breached"] += 1
            if r.is_terminal:
                stats["closed_vulns"] += 1
            else:
                stats["open_vulns"] += 1
        return stats

    def assign(
        self,
        vuln_id: str,
        assignee: str,
        actor: str = "system",
    ) -> VulnRecord:
        """分配负责人"""
        record = self.get(vuln_id)
        if record is None:
            raise ValueError(f"Vuln {vuln_id} not found")
        old_assignee = record.assignee
        record.assignee = assignee
        record.updated_at = datetime.now(UTC).isoformat(timespec="seconds")
        record.audit_trail.append(
            AuditEntry(
                action="assign",
                actor=actor,
                comment=f"Assigned from '{old_assignee}' to '{assignee}'",
            )
        )
        return record

    def add_tag(self, vuln_id: str, tag: str) -> VulnRecord:
        """添加标签"""
        record = self.get(vuln_id)
        if record is None:
            raise ValueError(f"Vuln {vuln_id} not found")
        if tag not in record.tags:
            record.tags.append(tag)
        return record

    def bulk_create(self, vulns: List[Dict[str, Any]]) -> List[VulnRecord]:
        """批量创建漏洞"""
        return [self.create(**v) for v in vulns]

    def export_json(self, output_path: str) -> str:
        """导出所有记录为JSON"""
        data = {
            "vulns": [r.to_dict() for r in self._records.values()],
            "statistics": self.get_statistics(),
            "exported_at": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        return output_path

    def import_json(self, input_path: str) -> int:
        """从JSON导入记录"""
        with open(input_path, encoding="utf-8") as f:
            data = json.load(f)
        count = 0
        for v in data.get("vulns", []):
            record = VulnRecord(
                vuln_id=v.get("vuln_id", ""),
                title=v.get("title", ""),
                severity=VulnSeverity(v.get("severity", "medium")),
                status=VulnStatus(v.get("status", "open")),
                cve_id=v.get("cve_id", ""),
                description=v.get("description", ""),
                component=v.get("component", ""),
                component_version=v.get("component_version", ""),
                assignee=v.get("assignee", ""),
                created_at=v.get("created_at", ""),
                updated_at=v.get("updated_at", ""),
                sla_deadline=v.get("sla_deadline", ""),
                tags=v.get("tags", []),
                metadata=v.get("metadata", {}),
            )
            for entry in v.get("audit_trail", []):
                record.audit_trail.append(
                    AuditEntry(
                        timestamp=entry.get("timestamp", ""),
                        action=entry.get("action", ""),
                        from_status=entry.get("from_status", ""),
                        to_status=entry.get("to_status", ""),
                        actor=entry.get("actor", ""),
                        comment=entry.get("comment", ""),
                    )
                )
            self._records[record.vuln_id] = record
            count += 1
        return count

    def delete(self, vuln_id: str) -> bool:
        """删除漏洞记录"""
        if vuln_id in self._records:
            del self._records[vuln_id]
            return True
        return False

    def search(self, query: str) -> List[VulnRecord]:
        """按标题/CVE/组件搜索"""
        q = query.lower()
        return [
            r
            for r in self._records.values()
            if q in r.title.lower() or q in r.cve_id.lower() or q in r.component.lower()
        ]


# ============================================================
# SLAChecker
# ============================================================


class SLAChecker:
    """SLA合规检查器"""

    def check(self, records: List[VulnRecord]) -> Dict[str, Any]:
        """检查SLA合规状态"""
        result: Dict[str, Any] = {
            "total": len(records),
            "compliant": 0,
            "breached": 0,
            "at_risk": 0,
            "breached_vulns": [],
            "at_risk_vulns": [],
        }
        for r in records:
            if r.is_terminal:
                result["compliant"] += 1
                continue
            if r.is_sla_breached:
                result["breached"] += 1
                result["breached_vulns"].append(r.vuln_id)
            elif r.sla_remaining < timedelta(hours=24):
                result["at_risk"] += 1
                result["at_risk_vulns"].append(r.vuln_id)
            else:
                result["compliant"] += 1
        return result

    def get_sla_deadline(self, severity: VulnSeverity) -> timedelta:
        return SLA_POLICY.get(severity, timedelta(days=90))


# ============================================================
# 便捷函数
# ============================================================


def _severity_from_finding(value: Any) -> VulnSeverity:
    raw = getattr(value, "value", value)
    s = str(raw or "medium").lower().strip()
    if s in {"crit", "critical"}:
        return VulnSeverity.CRITICAL
    if s in {"high"}:
        return VulnSeverity.HIGH
    if s in {"med", "medium"}:
        return VulnSeverity.MEDIUM
    if s in {"low"}:
        return VulnSeverity.LOW
    if s in {"info", "informational", "none"}:
        return VulnSeverity.INFO
    return VulnSeverity.MEDIUM


def ingest_unified_findings(
    findings: List[Any],
    *,
    manager: Optional[VulnLifecycleManager] = None,
    source: str = "full_scan",
    auto_confirm_submit_worthy: bool = True,
    max_records: int = 200,
) -> Dict[str, Any]:
    """Ingest UnifiedFinding-like objects into lifecycle OPEN records.

    Top1 ASPM closure: scan findings become tracked vulns with SLA.
    - False-positive verification_status are skipped (anti-noise).
    - Optional auto-confirm for submit-worthy / confirmed findings.
    Returns summary + created records (dicts). Never fabricates findings.
    """
    mgr = manager or VulnLifecycleManager()
    created: List[VulnRecord] = []
    skipped_fp = 0
    auto_confirmed = 0

    items = list(findings or [])[: max(0, int(max_records))]
    for f in items:
        if isinstance(f, dict):
            g = f.get
        else:

            def g(key: Any, default: str = "", finding: Any = f):  # noqa -> Any: E306
                return getattr(finding, key, default)

        verification = str(g("verification_status", "") or "").lower()
        if verification in {"false_positive", "fp", "rejected"}:
            skipped_fp += 1
            continue

        title = str(g("title", "") or g("rule_name", "") or "Untitled finding").strip()
        if not title:
            title = "Untitled finding"
        severity = _severity_from_finding(g("severity", "medium"))
        cwe = str(g("cwe_id", "") or g("cwe", "") or "")
        file_path = str(g("file_path", "") or g("location", "") or "")
        line_number = g("line_number", 0) or g("line", 0) or 0
        try:
            line_number = int(line_number)
        except Exception:
            line_number = 0
        description = str(g("description", "") or g("evidence", "") or g("message", "") or "")
        submit_decision = str(g("submit_decision", "") or "")
        quality_score = g("quality_score", None)
        source_tools = g("source_tools", []) or []
        if not isinstance(source_tools, list):
            source_tools = [str(source_tools)]

        rec = mgr.create(
            title=title,
            severity=severity,
            description=description[:2000],
            component=file_path,
            tags=[source] + [str(t) for t in source_tools[:5]],
            metadata={
                "cwe": cwe,
                "file_path": file_path,
                "line": line_number,
                "source": source,
                "verification_status": verification or "unverified",
                "submit_decision": submit_decision,
                "quality_score": quality_score,
                "cvss_score": g("cvss_score", None),
                "source_tools": source_tools[:10],
            },
        )

        # Auto-confirm high-confidence product path only.
        should_confirm = False
        if auto_confirm_submit_worthy:
            if verification in {"confirmed", "verified"}:
                should_confirm = True
            if submit_decision in {
                "SUBMIT_IMMEDIATELY",
                "SUBMIT_WITH_CAUTION",
            }:
                should_confirm = True
            try:
                if quality_score is not None and int(quality_score) >= 85:
                    should_confirm = True
            except Exception:
                pass
        if should_confirm:
            try:
                rec = mgr.transition(
                    rec.vuln_id,
                    VulnStatus.CONFIRMED,
                    actor="full_scan",
                    comment="auto-confirmed from scan quality/verification signals",
                )
                auto_confirmed += 1
            except Exception:
                # fail-closed on transition; keep OPEN
                pass
        created.append(rec)

    return {
        "success": True,
        "backend_status": "real",
        "created_count": len(created),
        "skipped_false_positive": skipped_fp,
        "auto_confirmed": auto_confirmed,
        "statistics": mgr.get_statistics(),
        "vulns": [r.to_dict() for r in created],
        "manager": mgr,
    }


def create_manager() -> VulnLifecycleManager:
    return VulnLifecycleManager()


def create_vuln(
    title: str,
    severity: str = "medium",
    **kwargs: Any,
) -> VulnRecord:
    mgr = VulnLifecycleManager()
    return mgr.create(title=title, severity=severity, **kwargs)


def check_sla(records: List[VulnRecord]) -> Dict[str, Any]:
    return SLAChecker().check(records)
