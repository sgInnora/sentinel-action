"""ScanRepository — SQLAlchemy-backed persistence for SaaS scans."""

from __future__ import annotations

import logging
import os
import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

from sqlalchemy import case, func, or_
from sqlalchemy.orm import Session

from src.api.services.db_models import SaasFile, SaasFinding, SaasQuota, SaasScan
from src.api.services.saas_db import SessionLocal, init_db


logger = logging.getLogger(__name__)
DEFAULT_TENANT_ID = "00000000-0000-0000-0000-000000000001"
# 免费层配额滚动周期 (月度重置)。原 bug: period_start=period_end=now 且 increment 无重置 →
# scans_used 到 scans_limit 后永久封锁 = 生命周期上限而非周期。常量便于按 billing 决策调整。
QUOTA_PERIOD = timedelta(days=30)


def _scan_to_dict(s: SaasScan) -> dict[str, Any]:
    return {
        "id": s.id,
        "file_name": s.file_name,
        "file_hash": s.file_hash or "",
        "format": s.file_format or "unknown",
        "tier": s.tier,
        "strategy": s.strategy or "STANDARD_STATIC",
        "status": s.status or "pending",
        "findings_count": s.findings_count or 0,
        "created_at": s.created_at.isoformat() if s.created_at else "",
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "final_report": s.final_report or "",
        "vuln_lifecycle": s.vuln_lifecycle_json or {},
    }


def _finding_to_dict(f: SaasFinding) -> dict[str, Any]:
    return {
        "id": f.id,
        "title": f.title,
        "severity": f.severity,
        "description": f.description or "",
        "file_path": f.file_path,
        "line_start": f.line_start,
        "cwe_id": f.cwe_id,
        "masvs_category": f.masvs_category,
        "tool_name": f.tool_name,
        "confidence": f.confidence or 0.0,
        "ai_explanation": f.ai_explanation,
        "fix_suggestion": f.fix_suggestion,
        "attack_scenario": f.attack_scenario,
    }


def _file_to_dict(f: SaasFile) -> dict[str, Any]:
    return {
        "id": f.id,
        "file_name": f.file_name,
        "file_size": f.file_size or 0,
        "format": f.file_format or "unknown",
        "sha256": f.sha256 or "",
        "status": f.status or "uploaded",
        "disk_path": f.disk_path,
        "file_path": f.disk_path,
        "created_at": f.created_at.isoformat() if f.created_at else "",
    }


class ScanRepository:
    """Tenant-scoped scan/finding/quota persistence."""

    def __init__(self, db: Session | None = None, tenant_id: str = DEFAULT_TENANT_ID) -> None:
        self._owns_session = db is None
        self.db: Session = db if db is not None else SessionLocal()
        self.tenant_id = tenant_id

    def __enter__(self) -> ScanRepository:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_session:
            self.db.close()

    def create_scan(self, data: dict) -> dict:
        scan = SaasScan(
            id=data.get("id") or uuid.uuid4().hex[:12],
            tenant_id=self.tenant_id,
            file_name=data.get("file_name", ""),
            file_hash=data.get("file_hash", ""),
            file_format=data.get("format", "unknown"),
            tier=data.get("tier", "L1"),
            strategy=data.get("strategy", "STANDARD_STATIC"),
            status="pending",
        )
        self.db.add(scan)
        self.db.commit()
        self.db.refresh(scan)
        return _scan_to_dict(scan)

    def get_scan(self, sid: str) -> dict | None:
        scan = (
            self.db.query(SaasScan)
            .filter(SaasScan.id == sid, SaasScan.tenant_id == self.tenant_id)
            .first()
        )
        return _scan_to_dict(scan) if scan else None

    def list_scans(self, page: int = 1, page_size: int = 50) -> tuple[list[dict], int]:
        q = (
            self.db.query(SaasScan)
            .filter(SaasScan.tenant_id == self.tenant_id)
            .order_by(SaasScan.created_at.desc())
        )
        total = q.count()
        rows = q.offset((page - 1) * page_size).limit(page_size).all()
        return [_scan_to_dict(r) for r in rows], total

    def update_scan(self, sid: str, updates: dict) -> None:
        scan = (
            self.db.query(SaasScan)
            .filter(SaasScan.id == sid, SaasScan.tenant_id == self.tenant_id)
            .first()
        )
        if not scan:
            return
        for k, v in updates.items():
            if k == "format":
                scan.file_format = v
            elif k == "vuln_lifecycle":
                scan.vuln_lifecycle_json = v
            elif k == "started_at" and isinstance(v, str):
                scan.started_at = datetime.fromisoformat(v.replace("Z", "+00:00"))
            elif k == "completed_at" and isinstance(v, str):
                scan.completed_at = datetime.fromisoformat(v.replace("Z", "+00:00"))
            elif hasattr(scan, k):
                setattr(scan, k, v)
        self.db.commit()

    def claim_scan_for_execution(self, sid: str) -> bool:
        """Atomically transition a scan pending/queued -> running.

        Returns True iff THIS call performed the transition. A concurrent
        second caller — or a scan already running/done/failed — gets False.
        This is the N4 guard against double-dispatch of an expensive scan:
        two concurrent ``/execute`` requests can no longer both pass a status
        read and both enqueue the job. Atomicity comes from the single
        ``UPDATE ... WHERE status IN (pending, queued)`` statement (row-locked
        under PostgreSQL READ COMMITTED); the WHERE clause makes the
        transition idempotent — only the winner sees a matched row.
        """
        rows = (
            self.db.query(SaasScan)
            .filter(
                SaasScan.id == sid,
                SaasScan.tenant_id == self.tenant_id,
                SaasScan.status.in_(("pending", "queued")),
            )
            .update(
                {"status": "running", "started_at": datetime.now(UTC)},
                synchronize_session=False,
            )
        )
        self.db.commit()
        return rows == 1

    def mark_as_queued(self, sid: str) -> bool:
        """Atomically transition a scan pending -> queued (前置于 Redis enqueue)。

        与 claim_scan_for_execution 配对: execute_scan 用本方法(pending→queued)后 enqueue,
        worker 用 claim(queued→running)。这样 execute 不直接 claim running — 消除 execute
        claim running 后 worker 再 claim(WHERE status IN pending,queued) 因已 running → rows=0
        静默丢弃 job 的 double-claim 死锁。WHERE status='pending' 保证并发第二个 /execute 不重复
        enqueue (幂等: 仅 winner 匹配一行)。
        """
        rows = (
            self.db.query(SaasScan)
            .filter(
                SaasScan.id == sid,
                SaasScan.tenant_id == self.tenant_id,
                SaasScan.status == "pending",
            )
            .update(
                {"status": "queued"},
                synchronize_session=False,
            )
        )
        self.db.commit()
        return rows == 1

    def save_findings(self, sid: str, findings: list[dict]) -> int:
        self.db.query(SaasFinding).filter(SaasFinding.scan_id == sid).delete()
        for f in findings:
            row = SaasFinding(
                id=str(uuid.uuid4()),  # Always fresh UUID
                scan_id=sid,
                tenant_id=self.tenant_id,
                title=f.get("title", "")[:500],
                severity=f.get("severity", "medium"),
                description=f.get("description", ""),
                file_path=f.get("file_path") or None,
                line_start=f.get("line_start"),
                cwe_id=f.get("cwe_id") or None,
                masvs_category=f.get("masvs_category") or None,
                tool_name=f.get("tool_name", "unknown"),
                confidence=f.get("confidence", 0.0),
                ai_explanation=f.get("ai_explanation"),
                fix_suggestion=f.get("fix_suggestion"),
                attack_scenario=f.get("attack_scenario"),
            )
            self.db.add(row)
        self.db.query(SaasScan).filter(
            SaasScan.id == sid, SaasScan.tenant_id == self.tenant_id
        ).update({"findings_count": len(findings)})
        self.db.commit()
        return len(findings)

    def get_findings(
        self, sid: str, severity: str | None = None, page: int = 1, page_size: int = 50
    ) -> tuple[list[dict], int]:
        q = self.db.query(SaasFinding).filter(
            SaasFinding.scan_id == sid, SaasFinding.tenant_id == self.tenant_id
        )
        if severity:
            q = q.filter(SaasFinding.severity == severity)
        total = q.count()
        rows = q.offset((page - 1) * page_size).limit(page_size).all()
        return [_finding_to_dict(r) for r in rows], total

    # --- Files (tenant-scoped; replaces the in-memory _files dict) ---

    def create_file(self, data: dict) -> dict:
        f = SaasFile(
            id=data.get("id") or uuid.uuid4().hex[:16],
            tenant_id=self.tenant_id,
            file_name=data.get("file_name", ""),
            file_size=data.get("file_size", 0),
            file_format=data.get("format", "unknown"),
            sha256=data.get("sha256") or None,
            status=data.get("status", "uploaded"),
            disk_path=data.get("disk_path"),
        )
        self.db.add(f)
        self.db.commit()
        self.db.refresh(f)
        return _file_to_dict(f)

    def get_file(self, fid: str) -> dict | None:
        f = (
            self.db.query(SaasFile)
            .filter(SaasFile.id == fid, SaasFile.tenant_id == self.tenant_id)
            .first()
        )
        return _file_to_dict(f) if f else None

    def get_file_by_hash(self, sha256: str) -> dict | None:
        """Tenant-scoped dedup lookup — never reveals another tenant's file."""
        f = (
            self.db.query(SaasFile)
            .filter(SaasFile.sha256 == sha256, SaasFile.tenant_id == self.tenant_id)
            .first()
        )
        return _file_to_dict(f) if f else None

    def update_file(self, fid: str, updates: dict) -> None:
        f = (
            self.db.query(SaasFile)
            .filter(SaasFile.id == fid, SaasFile.tenant_id == self.tenant_id)
            .first()
        )
        if not f:
            return
        for k, v in updates.items():
            if k == "format":
                f.file_format = v
            elif hasattr(f, k):
                setattr(f, k, v)
        self.db.commit()

    def get_file_disk_path(self, fid: str) -> str | None:
        f = (
            self.db.query(SaasFile)
            .filter(SaasFile.id == fid, SaasFile.tenant_id == self.tenant_id)
            .first()
        )
        if not f or not f.disk_path:
            return None
        return f.disk_path if os.path.exists(f.disk_path) else None

    def _reset_if_expired(self) -> bool:
        """周期到期则原子重置 scans_used=0 + 推进周期; 返回是否重置。

        免费层月度重置 (非生命周期上限)。条件 UPDATE (row-locked) 防并发双重重置:
        ``WHERE period_end <= now`` 才重置; 已被其他并发请求重置过 (period_end 推到未来) 的
        请求 WHERE 不匹配 → 跳过。重置只降 scans_used 从不升 → 不绕过 N4 原子配额门 (cost-DoS)。"""
        now = datetime.now(UTC)
        rows = (
            self.db.query(SaasQuota)
            .filter(
                SaasQuota.tenant_id == self.tenant_id,
                SaasQuota.period_end <= now,
            )
            .update(
                {
                    "scans_used": 0,
                    "period_start": now,
                    "period_end": now + QUOTA_PERIOD,
                },
                synchronize_session=False,
            )
        )
        self.db.commit()
        return rows > 0

    def check_quota(self) -> dict:
        q = self.db.query(SaasQuota).filter(SaasQuota.tenant_id == self.tenant_id).first()
        if not q:
            now = datetime.now(UTC)
            q = SaasQuota(
                tenant_id=self.tenant_id,
                plan="free",
                scans_limit=100,
                scans_used=0,
                credits_limit=0,
                credits_used=0,
                period_start=now,
                period_end=now + QUOTA_PERIOD,  # 原为 now (零时长周期→永不重置) → 真实 30d 周期
            )
            self.db.add(q)
            self.db.commit()
            self.db.refresh(q)
        elif self._reset_if_expired():
            # 周期到期懒重置 → 刷新以返回准确 scans_used (否则过期后仍显示满额)
            self.db.refresh(q)
        return {
            "plan": q.plan,
            "scans_used": q.scans_used or 0,
            "scans_limit": q.scans_limit,
            "credits_used": q.credits_used or 0,
            "credits_limit": q.credits_limit or 0,
        }

    def increment_scan_count(self) -> bool:
        """Atomically consume one scan-quota slot (含周期到期重置).

        Returns True iff a slot was available and consumed. N4 TOCTOU 防护: 单条 row-locked
        条件 UPDATE，只有空槽数量的调用者匹配到行。周期重置与消费**合并进同一条语句** (codex 对抗
        复核: 分成 reset+increment 两条独立 commit 有周期边界 race — A 在到期前获准、B 到期后重置
        清掉 A 的计数 → 实际放行量可能超新周期配额)。单条 CASE UPDATE 消除该间隙:
        - WHERE: 周期到期 (重置路径, 恒允许) 或 未满额 (正常路径) 才匹配
        - 到期 → scans_used=1 (本次为新周期首扫) + 推进 period; 否则 → scans_used+1
        应用层时间 (datetime.now(UTC)) 作 bound 值 (SQLite+PG 通用; 30d 周期下多实例时钟漂移可忽略)。
        """
        # First-call bootstrap: ensure the quota row exists. tenant_id is UNIQUE
        # so a concurrent bootstrap is deduped by the DB constraint.
        if not self.db.query(SaasQuota).filter(SaasQuota.tenant_id == self.tenant_id).first():
            self.check_quota()
        now = datetime.now(UTC)
        expired = SaasQuota.period_end <= now
        rows = (
            self.db.query(SaasQuota)
            .filter(
                SaasQuota.tenant_id == self.tenant_id,
                or_(
                    SaasQuota.period_end <= now,  # 到期 → 重置路径恒允许
                    func.coalesce(SaasQuota.scans_used, 0) < SaasQuota.scans_limit,
                ),
            )
            .update(
                {
                    "scans_used": case(
                        (expired, 1), else_=func.coalesce(SaasQuota.scans_used, 0) + 1
                    ),
                    "period_start": case((expired, now), else_=SaasQuota.period_start),
                    "period_end": case((expired, now + QUOTA_PERIOD), else_=SaasQuota.period_end),
                },
                synchronize_session=False,
            )
        )
        self.db.commit()
        return rows == 1


try:
    init_db()
    logger.info("[ScanRepository] DB initialized")
except RuntimeError:
    # 生产安全 guard (_assert_production_db_safe: sqlite-in-production, 含 SENTINEL_SAAS_DB_URL
    # 未设时的 sqlite fallback) 必须 fail-closed — 不可降级为 warning 后带病启动 (api+worker
    # 争同一 sqlite 文件写锁 → 数据损坏)。dev/staging 该 guard 不触发, 故不影响本地/测试。
    raise
except Exception as e:
    logger.warning(f"[ScanRepository] DB init failed: {e}")
