"""SaaS Scan Router — Uses ScanRepository for persistence."""

import asyncio
import logging
import os
import uuid
from datetime import UTC, datetime, timezone
from enum import StrEnum
from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from src.api.services.saas_auth import verify_api_key
from src.api.services.scan_repository import ScanRepository


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/scans", tags=["scans"])


class ScanTier(StrEnum):
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"
    AGENT = "AGENT"  # Agent-as-a-Service: LLM 自主编排 676 工具 + ai0day 深度分析


# rank-9: plan → 允许 tier 集合。free 层禁 L3/AGENT (675 工具 10-60min + GPU/LLM 成本)
# = 防成本 DoS (free 100 次 L3 = 数千美元基础设施成本)。哪 plan 访问哪 tier 是变现边界 —
# 此默认 free=静态双层, pro/enterprise=全量; 可按 billing 决策调整。未知 plan → fall back
# 到 free 的最严集合 (fail-safe: 配置错误不会意外放行贵 tier)。
_PLAN_ALLOWED_TIERS: dict[str, set[str]] = {
    "free": {"L1", "L2"},
    "pro": {"L1", "L2", "L3", "AGENT"},
    "enterprise": {"L1", "L2", "L3", "AGENT"},
}


class ScanStatus(StrEnum):
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class ReportFormat(StrEnum):
    SARIF = "sarif"
    JSON = "json"
    HTML = "html"
    MARKDOWN = "markdown"  # AGENT/L3 tier 自然语言深度报告 (final_report)


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ScanCreateRequest(BaseModel):
    file_id: str = Field(..., description="File ID from upload")
    tier: ScanTier = Field(ScanTier.L1)
    strategy: Optional[str] = None


class ScanResponse(BaseModel):
    id: str
    file_name: str
    file_hash: str
    format: str
    tier: str
    status: str
    strategy: str
    findings_count: int = 0
    created_at: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    # Top1 ASPM / report surfaces (optional for older rows)
    final_report: str = ""
    vuln_lifecycle: dict[str, Any] = Field(default_factory=dict)


class ScanListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    scans: list[ScanResponse]


class FindingResponse(BaseModel):
    id: str
    title: str
    severity: str
    description: str
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    cwe_id: Optional[str] = None
    masvs_category: Optional[str] = None
    tool_name: str
    confidence: float = 0.0
    ai_explanation: Optional[str] = None
    fix_suggestion: Optional[str] = None
    attack_scenario: Optional[str] = None


class FindingsListResponse(BaseModel):
    scan_id: str
    total: int
    page: int
    page_size: int
    findings: list[FindingResponse]


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _repo(tenant_id: str) -> ScanRepository:
    """Build a repository scoped to the *authenticated* tenant.

    tenant_id MUST come from verify_api_key (the API-Key -> tenant binding);
    never from a client-supplied value, or tenants can read each other's data.
    """
    return ScanRepository(tenant_id=tenant_id)


@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(req: ScanCreateRequest, tenant_id: str = Depends(verify_api_key)) -> Any:
    with _repo(tenant_id) as repo:
        # rank-9 plan-tier 门禁 (先于配额消费): free 层禁 L3/AGENT 防成本 DoS。置于
        # increment_scan_count 之前 → 被拒的扫描不消耗配额槽 (403 而非 429)。未知/缺失
        # plan → check_quota 会 bootstrap 为 free, _PLAN_ALLOWED_TIERS.get fallback 亦 free。
        plan = (repo.check_quota().get("plan") or "free").lower()
        if req.tier.value not in _PLAN_ALLOWED_TIERS.get(plan, _PLAN_ALLOWED_TIERS["free"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"{req.tier.value} scans require pro plan or higher (current plan: {plan})",
            )
        # H1 反滥用门禁: 扫描配额强制 (free plan scans_limit=100)。原 create_scan 无任何
        # quota/plan 检查 → 任意 API key 可无限触发扫描(含 L3 675 工具 10-60min)= 成本 DoS。
        # 注意: increment_scan_count 是非原子 SELECT+UPDATE, 高并发下有 TOCTOU;
        # 原子化 (UPDATE...WHERE scans_used<scans_limit RETURNING) 为后续独立项 (N4)。
        if not repo.increment_scan_count():
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Scan quota exceeded for this billing period",
            )
        sid = uuid.uuid4().hex[:12]
        s = repo.create_scan(
            {
                "id": sid,
                "file_name": f"upload_{req.file_id[:8]}",
                "tier": req.tier.value,
                "strategy": req.strategy or "STANDARD_STATIC",
                "format": "unknown",
            }
        )
        repo.update_scan(sid, {"s3_key": req.file_id})
        return ScanResponse(**s)


@router.get("", response_model=ScanListResponse)
async def list_scans(
    tenant_id: str = Depends(verify_api_key),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    with _repo(tenant_id) as repo:
        scans, total = repo.list_scans(page=page, page_size=page_size)
        return ScanListResponse(
            total=total, page=page, page_size=page_size, scans=[ScanResponse(**s) for s in scans]
        )


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str, tenant_id: str = Depends(verify_api_key)) -> Any:
    with _repo(tenant_id) as repo:
        s = repo.get_scan(scan_id)
        if not s:
            raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
        return ScanResponse(**s)


class LifecycleTransitionRequest(BaseModel):
    vuln_id: str
    to_status: str
    comment: str = ""


@router.get("/{scan_id}/lifecycle")
async def get_scan_lifecycle(scan_id: str, tenant_id: str = Depends(verify_api_key)) -> Any:
    """Return ASPM vuln lifecycle snapshot persisted for this scan."""
    with _repo(tenant_id) as repo:
        s = repo.get_scan(scan_id)
        if not s:
            raise HTTPException(status_code=404, detail="Scan not found")
        lc = s.get("vuln_lifecycle") or {}
        return {
            "scan_id": scan_id,
            "backend_status": lc.get("backend_status") or ("real" if lc else "unavailable"),
            "vuln_lifecycle": lc,
        }


@router.post("/{scan_id}/lifecycle/transition")
async def transition_scan_lifecycle(
    scan_id: str,
    req: LifecycleTransitionRequest,
    tenant_id: str = Depends(verify_api_key),
):
    """Transition a vuln in the scan's persisted lifecycle snapshot (FSM fail-closed)."""
    from src.analyzers_unified.ai.agentic_workflow.vuln_lifecycle import (
        VulnLifecycleManager,
        VulnRecord,
        VulnSeverity,
        VulnStatus,
    )

    with _repo(tenant_id) as repo:
        s = repo.get_scan(scan_id)
        if not s:
            raise HTTPException(status_code=404, detail="Scan not found")
        lc = dict(s.get("vuln_lifecycle") or {})
        vulns = list(lc.get("vulns") or [])
        target = None
        for v in vulns:
            if v.get("vuln_id") == req.vuln_id:
                target = v
                break
        if target is None:
            raise HTTPException(status_code=404, detail="Vuln not found in scan lifecycle")

        # rebuild minimal manager with this one record for FSM validation
        mgr = VulnLifecycleManager()
        try:
            sev = VulnSeverity(str(target.get("severity", "medium")).lower())
        except Exception:
            sev = VulnSeverity.MEDIUM
        try:
            st = VulnStatus(str(target.get("status", "open")).lower())
        except Exception:
            st = VulnStatus.OPEN
        rec = VulnRecord(
            vuln_id=target["vuln_id"],
            title=target.get("title") or "finding",
            severity=sev,
            status=st,
            description=target.get("description") or "",
            component=target.get("component") or "",
            metadata=target.get("metadata") or {},
            tags=target.get("tags") or [],
        )
        # preserve timestamps if present
        if target.get("created_at"):
            rec.created_at = target["created_at"]
        if target.get("updated_at"):
            rec.updated_at = target["updated_at"]
        if target.get("sla_deadline"):
            rec.sla_deadline = target["sla_deadline"]
        mgr._records[rec.vuln_id] = rec
        try:
            new_status = VulnStatus(req.to_status.lower())
            updated = mgr.transition(
                req.vuln_id,
                new_status,
                actor=f"tenant:{tenant_id}",
                comment=req.comment or "",
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        # write back into snapshot list
        updated_dict = updated.to_dict()
        for i, v in enumerate(vulns):
            if v.get("vuln_id") == req.vuln_id:
                vulns[i] = updated_dict
                break
        lc["vulns"] = vulns
        lc["backend_status"] = "real"
        lc["success"] = True
        # refresh stats best-effort
        try:
            lc["statistics"] = mgr.get_statistics()
        except Exception:
            pass
        repo.update_scan(scan_id, {"vuln_lifecycle": lc})
        return {
            "scan_id": scan_id,
            "success": True,
            "backend_status": "real",
            "vuln": updated_dict,
            "vuln_lifecycle": lc,
        }


@router.get("/{scan_id}/findings", response_model=FindingsListResponse)
async def get_findings(
    scan_id: str,
    tenant_id: str = Depends(verify_api_key),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    severity: Optional[Severity] = None,
):
    with _repo(tenant_id) as repo:
        if not repo.get_scan(scan_id):
            raise HTTPException(status_code=404, detail="Scan not found")
        sev = severity.value if severity else None
        items, total = repo.get_findings(scan_id, severity=sev, page=page, page_size=page_size)
        return FindingsListResponse(
            scan_id=scan_id,
            total=total,
            page=page,
            page_size=page_size,
            findings=[FindingResponse(**f) for f in items],
        )


@router.get("/{scan_id}/report")
async def get_report(
    scan_id: str,
    tenant_id: str = Depends(verify_api_key),
    fmt: ReportFormat = Query(ReportFormat.SARIF, alias="format"),
):
    with _repo(tenant_id) as repo:
        s = repo.get_scan(scan_id)
        if not s:
            raise HTTPException(status_code=404, detail="Scan not found")
        if s["status"] != "done":
            raise HTTPException(status_code=409, detail=f"Status: {s['status']}")
        fl, _ = repo.get_findings(scan_id, page=1, page_size=10000)
    if fmt == ReportFormat.JSON:
        return {
            "scan": s,
            "findings": fl,
            "vuln_lifecycle": s.get("vuln_lifecycle") or {},
        }
    if fmt == ReportFormat.MARKDOWN:
        # AGENT/L3 tier 自然语言深度报告 (LLM agent / full_scan security_report.md)
        return {
            "scan_id": scan_id,
            "tier": s.get("tier"),
            "final_report": s.get("final_report", ""),
        }
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in fl:
        rid = f.get("cwe_id") or f.get("tool_name", "unknown")
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "shortDescription": {"text": f.get("title", "")},
                "defaultConfiguration": {"level": "warning"},
            }
        r: dict[str, Any] = {
            "ruleId": rid,
            "level": "warning",
            "message": {"text": f.get("description", "")},
            "locations": [],
        }
        if f.get("file_path"):
            r["locations"].append(
                {"physicalLocation": {"artifactLocation": {"uri": f["file_path"]}}}
            )
        results.append(r)
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Sentinel",
                        "version": "0.8.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


async def _run_l3_full_scan(scan_id: str, tenant_id: str, file_path: str, file_format: str) -> None:
    """L3 Agentic: 确定性 675 工具 full_scan 深度扫描 (vs L1 30 工具).

    注: full_scan 10-60min/APK, in-process background task (无 restart/multi-worker 存活;
    Redis worker 路径 scan_worker.process_job 也支持 L3 且持久化)。共享 l3_executor 逻辑,
    off event loop via asyncio.to_thread。
    """
    from src.api.services.l3_executor import execute_l3_scan

    l3 = await asyncio.to_thread(execute_l3_scan, file_path, file_format)
    with _repo(tenant_id) as repo:
        repo.save_findings(scan_id, l3["findings"])
        repo.update_scan(
            scan_id,
            {
                "status": l3["status"],
                "completed_at": _now_iso(),
                "tools_total": l3["total_tools"],
                "tools_succeeded": l3["succeeded"],
                "duration_seconds": l3["duration_seconds"],
                "final_report": l3.get("final_report", ""),
                "vuln_lifecycle": l3.get("vuln_lifecycle") or {},
            },
        )
    logger.info(
        f"[scan {scan_id}] L3 full_scan done: {l3['succeeded']}/{l3['total_tools']} "
        f"tools, {len(l3['findings'])} findings"
    )


async def _run_agent_analysis(
    scan_id: str, tenant_id: str, file_path: str, file_format: str
) -> None:
    """Agent-as-a-Service: LLM 自主 agent 编排 676 工具 + ai0day 推理 → 深度报告.

    源码/ai0day 模型权重服务端, 客户只得 findings + final_report (远程托管保护)。共享
    agent_executor (两路径复用), off event loop via asyncio.to_thread。
    final_report + vuln_lifecycle 已持久化到 saas_scans。
    """
    from src.api.services.agent_executor import execute_agent_scan

    ag = await asyncio.to_thread(execute_agent_scan, file_path, file_format)
    with _repo(tenant_id) as repo:
        repo.save_findings(scan_id, ag["findings"])
        repo.update_scan(
            scan_id,
            {
                "status": ag["status"],
                "completed_at": _now_iso(),
                "tools_total": ag["iterations"],
                "tools_succeeded": ag["succeeded"],
                "duration_seconds": ag["duration_seconds"],
                "final_report": ag.get("final_report", ""),
            },
        )
    logger.info(
        f"[scan {scan_id}] AGENT analysis done: {ag['iterations']} iterations, "
        f"{len(ag['findings'])} findings, strategy={ag['strategy']}"
    )


async def _run_scan_job(
    scan_id: str, tenant_id: str, file_path: str, file_format: str, tier: str
) -> None:
    """Background scan job (H4). Runs after the API response is sent;
    progress/result are tracked in the repo and pollable via GET /{scan_id}.
    Heavy work stays off the event loop via asyncio.to_thread.

    tier 分派: L1/L2 → execute_l1_scan (30 工具, +L2 explainer); L3 → sentinel_full_scan
    (675 工具确定性深度扫描)。"""
    try:
        if tier == "L3":
            # L3 Agentic: 675 工具深度扫描 (自带 consensus/攻击链/符号执行, 不叠 L2 explainer)
            await _run_l3_full_scan(scan_id, tenant_id, file_path, file_format)
            return
        if tier == "AGENT":
            # Agent-as-a-Service: LLM 自主编排 676 工具 + ai0day 深度分析
            await _run_agent_analysis(scan_id, tenant_id, file_path, file_format)
            return
        from src.api.services.l1_executor import execute_l1_scan

        l1_result = await asyncio.to_thread(execute_l1_scan, file_path, file_format)
        findings = l1_result.get("findings", [])
        l2_info: dict[str, Any] = {"explained": 0}
        # L3 已在上方提前 return (自带深度分析不叠 L2 explainer) → 此处仅 L2 可达。
        if tier == "L2" and findings:
            try:
                from src.api.services.l2_explainer import execute_l2_pipeline

                l2_result = await asyncio.to_thread(execute_l2_pipeline, findings)
                findings = l2_result.get("enhanced_findings", findings)
                l2_info = {
                    "explained": l2_result.get("explained", 0),
                    "l2_duration": l2_result.get("duration_seconds", 0),
                }
            except Exception as l2_err:
                logger.warning(f"[L2] Pipeline failed: {l2_err}")
        with _repo(tenant_id) as repo:
            repo.save_findings(scan_id, findings)
            sts = "done" if l1_result["succeeded"] > 0 else "failed"
            update = {
                "status": sts,
                "completed_at": _now_iso(),
                "tools_total": l1_result.get("total_tools", 0),
                "tools_succeeded": l1_result.get("succeeded", 0),
                "duration_seconds": l1_result.get("duration_seconds", 0),
            }
            # persist L2 explained count so it's visible when polling GET /{scan_id}
            update.update(l2_info)
            repo.update_scan(scan_id, update)
    except Exception as e:
        logger.error(f"[scan {scan_id}] background job failed: {e}")
        with _repo(tenant_id) as repo:
            repo.update_scan(
                scan_id,
                {"status": "failed", "completed_at": _now_iso(), "error_message": str(e)[:500]},
            )


@router.post("/{scan_id}/execute", status_code=202)
async def execute_scan(
    scan_id: str,
    background_tasks: BackgroundTasks,
    tenant_id: str = Depends(verify_api_key),
):
    """Start an L1(+L2) scan asynchronously and return immediately (H4).

    The request only validates + enqueues; the scan runs as a FastAPI background
    task and its status is pollable via GET /{scan_id}. (In-process background
    task — no restart/multi-worker survival; a Redis worker queue is the next
    upgrade.)
    """
    with _repo(tenant_id) as repo:
        # rank-9 防御纵深: execute 时复核 plan-tier (create 后 plan 可能降级, 或历史 scan 早于
        # create 门禁)。读 scan 存储的 tier 对当前 plan 校验, 不允许 → 403 (不 claim, 不 enqueue,
        # 不消耗昂贵资源)。置于 mark_as_queued 之前 → 被拒 scan 不会卡在 queued 态。
        _scan_pre = repo.get_scan(scan_id)
        if not _scan_pre:
            raise HTTPException(status_code=404, detail="Scan not found")
        _plan = (repo.check_quota().get("plan") or "free").lower()
        if _scan_pre["tier"] not in _PLAN_ALLOWED_TIERS.get(_plan, _PLAN_ALLOWED_TIERS["free"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"{_scan_pre['tier']} scans require pro plan or higher (current plan: {_plan})",
            )
        # N4: atomic mark pending -> queued FIRST (row-locked UPDATE, winner only)。
        # 消除 TOCTOU: 两并发 /execute 只有一个匹配 status='pending', 第二个 409 不重复 enqueue
        # (expensive L3 675-tool cost DoS)。标 queued 不直接 claim running — worker(或 in-process
        # 降级) 用 claim(queued→running) 派发, 消除 execute claim running 后 worker claim 因已
        # running → rows=0 静默丢弃 job 的 double-claim 死锁。
        if not repo.mark_as_queued(scan_id):
            s = repo.get_scan(scan_id)
            if not s:
                raise HTTPException(status_code=404, detail="Scan not found")
            raise HTTPException(status_code=409, detail=f"Cannot execute: status={s['status']}")
        # We own the scan (status is now "running"). Resolve file metadata; on
        # any preflight failure roll the scan back to "failed" so a claimed scan
        # is never left stuck in "running".
        try:
            s = repo.get_scan(scan_id)
            from src.api.services.db_models import SaasScan

            scan_row = (
                repo.db.query(SaasScan)
                .filter(SaasScan.id == scan_id, SaasScan.tenant_id == repo.tenant_id)
                .first()
            )
            file_id = scan_row.s3_key if scan_row and scan_row.s3_key else ""
            # File metadata is now tenant-scoped via the same repo (no global _files dict).
            fi = (repo.get_file(file_id) or {}) if file_id else {}
            file_name = os.path.basename(fi.get("file_name", s["file_name"]))
            file_format = fi.get("format", s["format"])
            disk_path = repo.get_file_disk_path(file_id) if file_id else None
            if disk_path:
                file_path = disk_path
            else:
                upload_base = "/tmp/sentinel_uploads"
                candidate = os.path.realpath(os.path.join(upload_base, file_id, file_name))
                if not candidate.startswith(os.path.realpath(upload_base) + os.sep):
                    raise HTTPException(status_code=400, detail="Invalid file path")
                file_path = candidate
            tier = s["tier"]
            repo.update_scan(
                scan_id,
                {
                    "file_name": file_name,
                    "file_format": file_format,
                    "file_hash": fi.get("sha256", ""),
                },
            )
        except HTTPException:
            repo.update_scan(
                scan_id,
                {
                    "status": "failed",
                    "completed_at": _now_iso(),
                    "error_message": "execute preflight failed",
                },
            )
            raise

    # 派发: Redis 持久队列优先 (sentinel-saas-worker 容器跨进程/重启存活, worker claim queued→running);
    # 不可用降级 in-process background task (无重启存活, 但保证单机开发/无 Redis 环境仍可扫描)。
    from src.api.services.scan_worker import enqueue_scan

    if enqueue_scan(scan_id, tenant_id, file_id, file_format, tier):
        return {
            "scan_id": scan_id,
            "status": "queued",
            "message": "scan queued; poll GET /{scan_id} for status",
        }
    # Redis 不可用降级: claim queued→running (原子, 防降级与 worker 双执行) + in-process task。
    with _repo(tenant_id) as repo:
        repo.claim_scan_for_execution(scan_id)
    background_tasks.add_task(_run_scan_job, scan_id, tenant_id, file_path, file_format, tier)
    return {
        "scan_id": scan_id,
        "status": "running",
        "message": "scan started (in-process fallback); poll GET /{scan_id} for status",
    }
