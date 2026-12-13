"""【c457 新增】审计日志 REST API——审计日志 API 化（P2 / Phase 3 第 1 项）。

提供审计日志的查询/导出/合规报告生成。
合规框架: SOC2 / ISO27001 / PCI-DSS。

端点:
  GET  /v1/audit-logs                    — 审计日志查询（分页 + 多维过滤）
  GET  /v1/audit-logs/export             — 审计日志导出（JSON/CSV）
  GET  /v1/audit-logs/compliance-report   — 合规报告生成（SOC2/ISO27001/PCI-DSS）
  GET  /v1/audit-logs/statistics         — 审计日志统计（按类别/严重度/时间分布）
  POST /v1/audit-logs                    — 记录审计事件（内部触发）
"""

from __future__ import annotations

import csv
import io
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from src.api.services.db_models import SaasAuditLog
from src.api.services.saas_auth import verify_api_key
from src.api.services.saas_db import SessionLocal
from src.core.audit import AuditCategory, AuditSeverity


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1", tags=["audit-logs"])

VALID_CATEGORIES = {c.value for c in AuditCategory}
VALID_SEVERITIES = {s.value for s in AuditSeverity}

COMPLIANCE_FRAMEWORKS = {
    "soc2": {
        "name": "SOC 2 Type II",
        "description": "Service Organization Control 2——安全/可用性/处理完整性/保密性/隐私性",
        "control_mapping": {
            "CC6.1": "逻辑访问控制——认证与授权事件审计",
            "CC6.2": "访问控制——数据访问事件审计",
            "CC7.2": "系统监控——异常活动检测与告警",
        },
    },
    "iso27001": {
        "name": "ISO/IEC 27001:2022",
        "description": "信息安全管理体系——要求",
        "control_mapping": {
            "A.8.15": "日志记录——审计日志的生成与保护",
            "A.8.16": "监控活动——异常事件检测与响应",
            "A.5.15": "访问控制——访问权限管理",
        },
    },
    "pci-dss": {
        "name": "PCI DSS v4.0",
        "description": "支付卡行业数据安全标准",
        "control_mapping": {
            "Req-10.2": "审计日志——记录所有访问与操作事件",
            "Req-10.3": "日志保护——审计日志的完整性与保护",
            "Req-10.5": "日志保留——审计日志的保留期限",
        },
    },
}


class AuditLogResponse(BaseModel):
    id: str
    tenant_id: str
    user_id: Optional[str] = None
    category: str
    event: str
    severity: str
    details: Optional[dict] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    resource: Optional[str] = None
    created_at: str


class AuditLogListResponse(BaseModel):
    audit_logs: list[AuditLogResponse]
    total: int
    limit: int
    offset: int


class AuditLogCreateRequest(BaseModel):
    category: str = Field(..., max_length=20)
    event: str = Field(..., max_length=100)
    severity: str = Field("info", max_length=20)
    details: Optional[dict] = None
    ip_address: Optional[str] = Field(None, max_length=45)
    user_agent: Optional[str] = Field(None, max_length=500)
    resource: Optional[str] = Field(None, max_length=500)
    user_id: Optional[str] = Field(None, max_length=36)


class ComplianceReportResponse(BaseModel):
    framework: str
    framework_name: str
    description: str
    report_generated_at: str
    period_start: str
    period_end: str
    total_events: int
    events_by_category: dict
    events_by_severity: dict
    control_mapping: dict
    compliance_status: str


class AuditLogStatisticsResponse(BaseModel):
    total_events: int
    events_by_category: dict
    events_by_severity: dict
    events_by_day: dict
    period_start: str
    period_end: str


def _to_response(a: SaasAuditLog) -> AuditLogResponse:
    return AuditLogResponse(
        id=a.id,
        tenant_id=a.tenant_id,
        user_id=a.user_id,
        category=a.category,
        event=a.event,
        severity=a.severity,
        details=a.details,
        ip_address=a.ip_address,
        user_agent=a.user_agent,
        resource=a.resource,
        created_at=a.created_at.isoformat() if a.created_at else "",
    )


def _apply_filters(
    q,
    tenant_id: str,
    category: Optional[str],
    severity: Optional[str],
    event: Optional[str],
    user_id: Optional[str],
    start_time: Optional[datetime],
    end_time: Optional[datetime],
):
    """应用多维过滤条件。"""
    q = q.filter(SaasAuditLog.tenant_id == tenant_id)
    if category:
        q = q.filter(SaasAuditLog.category == category)
    if severity:
        q = q.filter(SaasAuditLog.severity == severity)
    if event:
        q = q.filter(SaasAuditLog.event.contains(event))
    if user_id:
        q = q.filter(SaasAuditLog.user_id == user_id)
    if start_time:
        q = q.filter(SaasAuditLog.created_at >= start_time)
    if end_time:
        q = q.filter(SaasAuditLog.created_at <= end_time)
    return q


@router.get("/audit-logs", response_model=AuditLogListResponse)
async def list_audit_logs(
    tenant_id: str = Depends(verify_api_key),
    category: Optional[str] = Query(
        None, description="按类别过滤（auth/access/analysis/admin/security/ai）"
    ),
    severity: Optional[str] = Query(None, description="按严重度过滤（info/warning/critical）"),
    event: Optional[str] = Query(None, description="按事件名过滤（模糊匹配）"),
    user_id: Optional[str] = Query(None, description="按用户过滤"),
    start_time: Optional[datetime] = Query(None, description="起始时间（ISO 8601）"),
    end_time: Optional[datetime] = Query(None, description="结束时间（ISO 8601）"),
    limit: int = Query(50, ge=1, le=200, description="分页大小"),
    offset: int = Query(0, ge=0, description="分页偏移"),
):
    """审计日志查询（分页 + 多维过滤）。"""
    if category and category not in VALID_CATEGORIES:
        raise HTTPException(status_code=422, detail=f"Invalid category: {category}")
    if severity and severity not in VALID_SEVERITIES:
        raise HTTPException(status_code=422, detail=f"Invalid severity: {severity}")
    db = SessionLocal()
    try:
        q = db.query(SaasAuditLog)
        q = _apply_filters(q, tenant_id, category, severity, event, user_id, start_time, end_time)
        total = q.count()
        rows = q.order_by(SaasAuditLog.created_at.desc()).limit(limit).offset(offset).all()
        return AuditLogListResponse(
            audit_logs=[_to_response(r) for r in rows], total=total, limit=limit, offset=offset
        )
    finally:
        db.close()


@router.get("/audit-logs/export")
async def export_audit_logs(
    tenant_id: str = Depends(verify_api_key),
    format: str = Query("json", description="导出格式（json/csv）"),
    category: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    limit: int = Query(10000, ge=1, le=50000, description="导出条数上限"),
):
    """审计日志导出（JSON/CSV）。"""
    if format not in ("json", "csv"):
        raise HTTPException(
            status_code=422, detail=f"Invalid format: {format}. Must be json or csv"
        )
    db = SessionLocal()
    try:
        q = db.query(SaasAuditLog)
        q = _apply_filters(q, tenant_id, category, severity, None, None, start_time, end_time)
        rows = q.order_by(SaasAuditLog.created_at.desc()).limit(limit).all()
        if format == "json":
            content = json.dumps(
                [_to_response(r).model_dump() for r in rows], ensure_ascii=False, indent=2
            )
            return StreamingResponse(
                io.StringIO(content),
                media_type="application/json",
                headers={
                    "Content-Disposition": f"attachment; filename=audit_logs_{tenant_id}.json"
                },
            )
        else:  # csv
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(
                [
                    "id",
                    "timestamp",
                    "category",
                    "event",
                    "severity",
                    "user_id",
                    "ip_address",
                    "resource",
                    "details",
                ]
            )
            for r in rows:
                writer.writerow(
                    [
                        r.id,
                        r.created_at.isoformat() if r.created_at else "",
                        r.category,
                        r.event,
                        r.severity,
                        r.user_id or "",
                        r.ip_address or "",
                        r.resource or "",
                        json.dumps(r.details, ensure_ascii=False) if r.details else "",
                    ]
                )
            return StreamingResponse(
                io.StringIO(output.getvalue()),
                media_type="text/csv",
                headers={"Content-Disposition": f"attachment; filename=audit_logs_{tenant_id}.csv"},
            )
    finally:
        db.close()


@router.get("/audit-logs/compliance-report", response_model=ComplianceReportResponse)
async def generate_compliance_report(
    tenant_id: str = Depends(verify_api_key),
    framework: str = Query("soc2", description="合规框架（soc2/iso27001/pci-dss）"),
    days: int = Query(30, ge=1, le=365, description="报告周期（天数）"),
):
    """合规报告生成（SOC2/ISO27001/PCI-DSS）。"""
    if framework not in COMPLIANCE_FRAMEWORKS:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid framework: {framework}. "
            f"Must be one of: {sorted(COMPLIANCE_FRAMEWORKS)}",
        )
    fw = COMPLIANCE_FRAMEWORKS[framework]
    end_time = datetime.now(UTC)
    start_time = end_time - timedelta(days=days)

    db = SessionLocal()
    try:
        q = db.query(SaasAuditLog).filter(
            SaasAuditLog.tenant_id == tenant_id,
            SaasAuditLog.created_at >= start_time,
            SaasAuditLog.created_at <= end_time,
        )
        total = q.count()

        # 按类别统计
        by_category = {}
        for cat in VALID_CATEGORIES:
            by_category[cat] = q.filter(SaasAuditLog.category == cat).count()

        # 按严重度统计
        by_severity = {}
        for sev in VALID_SEVERITIES:
            by_severity[sev] = q.filter(SaasAuditLog.severity == sev).count()

        # 合规状态判定
        compliance_status = "compliant"
        if by_severity.get("critical", 0) > 0:
            compliance_status = "attention_required"
        if total == 0:
            compliance_status = "no_data"

        return ComplianceReportResponse(
            framework=framework,
            framework_name=fw["name"],
            description=fw["description"],
            report_generated_at=datetime.now(UTC).isoformat(),
            period_start=start_time.isoformat(),
            period_end=end_time.isoformat(),
            total_events=total,
            events_by_category=by_category,
            events_by_severity=by_severity,
            control_mapping=fw["control_mapping"],
            compliance_status=compliance_status,
        )
    finally:
        db.close()


@router.get("/audit-logs/statistics", response_model=AuditLogStatisticsResponse)
async def get_audit_statistics(
    tenant_id: str = Depends(verify_api_key),
    days: int = Query(30, ge=1, le=365, description="统计周期（天数）"),
):
    """审计日志统计（按类别/严重度/时间分布）。"""
    end_time = datetime.now(UTC)
    start_time = end_time - timedelta(days=days)

    db = SessionLocal()
    try:
        q = db.query(SaasAuditLog).filter(
            SaasAuditLog.tenant_id == tenant_id,
            SaasAuditLog.created_at >= start_time,
            SaasAuditLog.created_at <= end_time,
        )
        total = q.count()

        by_category = {}
        for cat in VALID_CATEGORIES:
            by_category[cat] = q.filter(SaasAuditLog.category == cat).count()

        by_severity = {}
        for sev in VALID_SEVERITIES:
            by_severity[sev] = q.filter(SaasAuditLog.severity == sev).count()

        # 按天统计
        by_day = {}
        rows = q.all()
        for r in rows:
            day = r.created_at.strftime("%Y-%m-%d") if r.created_at else "unknown"
            by_day[day] = by_day.get(day, 0) + 1

        return AuditLogStatisticsResponse(
            total_events=total,
            events_by_category=by_category,
            events_by_severity=by_severity,
            events_by_day=by_day,
            period_start=start_time.isoformat(),
            period_end=end_time.isoformat(),
        )
    finally:
        db.close()


@router.post("/audit-logs", response_model=AuditLogResponse, status_code=201)
async def create_audit_log(
    req: AuditLogCreateRequest,
    tenant_id: str = Depends(verify_api_key),
):
    """记录审计事件（内部触发——如认证成功/失败/数据访问/配置变更）。"""
    if req.category not in VALID_CATEGORIES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid category: {req.category}. Must be one of: {sorted(VALID_CATEGORIES)}",
        )
    if req.severity not in VALID_SEVERITIES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid severity: {req.severity}. Must be one of: {sorted(VALID_SEVERITIES)}",
        )
    db = SessionLocal()
    try:
        row = SaasAuditLog(
            tenant_id=tenant_id,
            user_id=req.user_id,
            category=req.category,
            event=req.event,
            severity=req.severity,
            details=req.details,
            ip_address=req.ip_address,
            user_agent=req.user_agent,
            resource=req.resource,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return _to_response(row)
    finally:
        db.close()
