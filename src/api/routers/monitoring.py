"""【c461 新增】实时监控/告警 REST API——实时监控/告警 API 化（P1）。

提供监控指标采集/查询/历史 + 告警规则管理 + 告警通知触发。
复用 WebSocket 服务层内部能力（WebSocketMonitor——连接统计 + 全局统计）。

端点:
  POST   /v1/metrics                          — 上报监控指标
  GET    /v1/metrics                          — 查询监控指标（最新值/历史）
  GET    /v1/metrics/latest                   — 查询各指标类型最新值
  GET    /v1/alert-rules                      — 告警规则列表
  POST   /v1/alert-rules                      — 创建告警规则
  PUT    /v1/alert-rules/{rule_id}            — 更新告警规则
  DELETE /v1/alert-rules/{rule_id}            — 删除告警规则
  GET    /v1/alerts                           — 告警列表（分页 + 状态过滤）
  POST   /v1/alerts/{alert_id}/acknowledge    — 确认告警
  POST   /v1/alerts/{alert_id}/resolve         — 解决告警
  POST   /v1/alerts/evaluate                  — 触发告警评估（检查活跃规则）
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from src.api.services.db_models import SaasAlert, SaasAlertRule, SaasMetric
from src.api.services.saas_auth import verify_api_key
from src.api.services.saas_db import SessionLocal


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/v1", tags=["monitoring"])

VALID_METRIC_TYPES = {
    "system.cpu",
    "system.memory",
    "system.disk",
    "system.network",
    "scan.active",
    "scan.queued",
    "api.requests",
    "api.errors",
    "quota.usage",
    "tenant.active_users",
}
VALID_CONDITION_OPERATORS = {"gt", "lt", "gte", "lte", "eq"}
VALID_SEVERITIES = {"info", "warning", "critical"}
VALID_ALERT_STATUSES = {"firing", "acknowledged", "resolved"}
VALID_RULE_STATUSES = {"active", "inactive"}


class MetricReportRequest(BaseModel):
    metric_type: str = Field(..., max_length=50)
    metric_name: str = Field(..., max_length=100)
    value: float
    unit: Optional[str] = Field(None, max_length=20)
    labels: Optional[dict] = None


class MetricResponse(BaseModel):
    id: str
    tenant_id: str
    metric_type: str
    metric_name: str
    value: float
    unit: Optional[str] = None
    labels: Optional[dict] = None
    timestamp: str


class MetricListResponse(BaseModel):
    metrics: list[MetricResponse]
    total: int
    limit: int
    offset: int


class LatestMetricsResponse(BaseModel):
    latest: dict  # metric_type -> MetricResponse


class AlertRuleResponse(BaseModel):
    id: str
    tenant_id: str
    name: str
    description: Optional[str] = None
    metric_type: str
    condition_operator: str
    threshold_value: float
    duration_seconds: int
    severity: str
    status: str
    notification_channels: Optional[list] = None
    created_at: str
    updated_at: str


class AlertRuleListResponse(BaseModel):
    rules: list[AlertRuleResponse]
    total: int
    limit: int
    offset: int


class AlertRuleCreateRequest(BaseModel):
    name: str = Field(..., max_length=100)
    description: Optional[str] = Field(None, max_length=1000)
    metric_type: str = Field(..., max_length=50)
    condition_operator: str = Field("gt", max_length=10)
    threshold_value: float
    duration_seconds: int = Field(60, ge=1, le=86400)
    severity: str = Field("warning", max_length=20)
    notification_channels: Optional[list] = None


class AlertRuleUpdateRequest(BaseModel):
    name: Optional[str] = Field(None, max_length=100)
    description: Optional[str] = Field(None, max_length=1000)
    condition_operator: Optional[str] = Field(None, max_length=10)
    threshold_value: Optional[float] = None
    duration_seconds: Optional[int] = Field(None, ge=1, le=86400)
    severity: Optional[str] = Field(None, max_length=20)
    status: Optional[str] = Field(None, max_length=20)
    notification_channels: Optional[list] = None


class AlertResponse(BaseModel):
    id: str
    tenant_id: str
    rule_id: str
    rule_name: str
    metric_type: str
    metric_value: float
    threshold_value: float
    severity: str
    status: str
    message: Optional[str] = None
    triggered_at: str
    acknowledged_at: Optional[str] = None
    acknowledged_by: Optional[str] = None
    resolved_at: Optional[str] = None
    created_at: str


class AlertListResponse(BaseModel):
    alerts: list[AlertResponse]
    total: int
    limit: int
    offset: int


class AlertEvaluateResponse(BaseModel):
    evaluated_rules: int
    triggered_alerts: int
    alerts: list[AlertResponse]


def _metric_to_response(m: SaasMetric) -> MetricResponse:
    return MetricResponse(
        id=m.id,
        tenant_id=m.tenant_id,
        metric_type=m.metric_type,
        metric_name=m.metric_name,
        value=m.value,
        unit=m.unit,
        labels=m.labels,
        timestamp=m.timestamp.isoformat() if m.timestamp else "",
    )


def _rule_to_response(r: SaasAlertRule) -> AlertRuleResponse:
    return AlertRuleResponse(
        id=r.id,
        tenant_id=r.tenant_id,
        name=r.name,
        description=r.description,
        metric_type=r.metric_type,
        condition_operator=r.condition_operator,
        threshold_value=r.threshold_value,
        duration_seconds=r.duration_seconds,
        severity=r.severity,
        status=r.status,
        notification_channels=r.notification_channels,
        created_at=r.created_at.isoformat() if r.created_at else "",
        updated_at=r.updated_at.isoformat() if r.updated_at else "",
    )


def _alert_to_response(a: SaasAlert) -> AlertResponse:
    return AlertResponse(
        id=a.id,
        tenant_id=a.tenant_id,
        rule_id=a.rule_id,
        rule_name=a.rule_name,
        metric_type=a.metric_type,
        metric_value=a.metric_value,
        threshold_value=a.threshold_value,
        severity=a.severity,
        status=a.status,
        message=a.message,
        triggered_at=a.triggered_at.isoformat() if a.triggered_at else "",
        acknowledged_at=a.acknowledged_at.isoformat() if a.acknowledged_at else None,
        acknowledged_by=a.acknowledged_by,
        resolved_at=a.resolved_at.isoformat() if a.resolved_at else None,
        created_at=a.created_at.isoformat() if a.created_at else "",
    )


def _check_condition(value: float, operator: str, threshold: float) -> bool:
    """检查告警条件。"""
    if operator == "gt":
        return value > threshold
    if operator == "lt":
        return value < threshold
    if operator == "gte":
        return value >= threshold
    if operator == "lte":
        return value <= threshold
    if operator == "eq":
        return value == threshold
    return False


@router.post("/metrics", response_model=MetricResponse, status_code=201)
async def report_metric(
    req: MetricReportRequest,
    tenant_id: str = Depends(verify_api_key),
):
    """上报监控指标。"""
    if req.metric_type not in VALID_METRIC_TYPES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid metric_type: {req.metric_type}. "
            f"Must be one of: {sorted(VALID_METRIC_TYPES)}",
        )
    db = SessionLocal()
    try:
        row = SaasMetric(
            tenant_id=tenant_id,
            metric_type=req.metric_type,
            metric_name=req.metric_name,
            value=req.value,
            unit=req.unit,
            labels=req.labels,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return _metric_to_response(row)
    finally:
        db.close()


@router.get("/metrics", response_model=MetricListResponse)
async def query_metrics(
    tenant_id: str = Depends(verify_api_key),
    metric_type: Optional[str] = Query(None, description="按指标类型过滤"),
    start_time: Optional[datetime] = Query(None, description="起始时间（ISO 8601）"),
    end_time: Optional[datetime] = Query(None, description="结束时间（ISO 8601）"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    """查询监控指标（历史数据）。"""
    if metric_type and metric_type not in VALID_METRIC_TYPES:
        raise HTTPException(status_code=422, detail=f"Invalid metric_type: {metric_type}")
    db = SessionLocal()
    try:
        q = db.query(SaasMetric).filter(SaasMetric.tenant_id == tenant_id)
        if metric_type:
            q = q.filter(SaasMetric.metric_type == metric_type)
        if start_time:
            q = q.filter(SaasMetric.timestamp >= start_time)
        if end_time:
            q = q.filter(SaasMetric.timestamp <= end_time)
        total = q.count()
        rows = q.order_by(SaasMetric.timestamp.desc()).limit(limit).offset(offset).all()
        return MetricListResponse(
            metrics=[_metric_to_response(r) for r in rows], total=total, limit=limit, offset=offset
        )
    finally:
        db.close()


@router.get("/metrics/latest", response_model=LatestMetricsResponse)
async def get_latest_metrics(
    tenant_id: str = Depends(verify_api_key),
):
    """查询各指标类型最新值。"""
    db = SessionLocal()
    try:
        latest = {}
        for mt in VALID_METRIC_TYPES:
            row = (
                db.query(SaasMetric)
                .filter(SaasMetric.tenant_id == tenant_id, SaasMetric.metric_type == mt)
                .order_by(SaasMetric.timestamp.desc())
                .first()
            )
            if row:
                latest[mt] = _metric_to_response(row).model_dump()
        return LatestMetricsResponse(latest=latest)
    finally:
        db.close()


@router.get("/alert-rules", response_model=AlertRuleListResponse)
async def list_alert_rules(
    tenant_id: str = Depends(verify_api_key),
    status: Optional[str] = Query(None, description="按状态过滤"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    """告警规则列表。"""
    if status and status not in VALID_RULE_STATUSES:
        raise HTTPException(status_code=422, detail=f"Invalid status: {status}")
    db = SessionLocal()
    try:
        q = db.query(SaasAlertRule).filter(SaasAlertRule.tenant_id == tenant_id)
        if status:
            q = q.filter(SaasAlertRule.status == status)
        total = q.count()
        rows = q.order_by(SaasAlertRule.created_at.desc()).limit(limit).offset(offset).all()
        return AlertRuleListResponse(
            rules=[_rule_to_response(r) for r in rows], total=total, limit=limit, offset=offset
        )
    finally:
        db.close()


@router.post("/alert-rules", response_model=AlertRuleResponse, status_code=201)
async def create_alert_rule(
    req: AlertRuleCreateRequest,
    tenant_id: str = Depends(verify_api_key),
):
    """创建告警规则。"""
    if req.metric_type not in VALID_METRIC_TYPES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid metric_type: {req.metric_type}. "
            f"Must be one of: {sorted(VALID_METRIC_TYPES)}",
        )
    if req.condition_operator not in VALID_CONDITION_OPERATORS:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid condition_operator: {req.condition_operator}. "
            f"Must be one of: {sorted(VALID_CONDITION_OPERATORS)}",
        )
    if req.severity not in VALID_SEVERITIES:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid severity: {req.severity}. Must be one of: {sorted(VALID_SEVERITIES)}",
        )
    db = SessionLocal()
    try:
        row = SaasAlertRule(
            tenant_id=tenant_id,
            name=req.name,
            description=req.description,
            metric_type=req.metric_type,
            condition_operator=req.condition_operator,
            threshold_value=req.threshold_value,
            duration_seconds=req.duration_seconds,
            severity=req.severity,
            notification_channels=req.notification_channels,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return _rule_to_response(row)
    finally:
        db.close()


@router.put("/alert-rules/{rule_id}", response_model=AlertRuleResponse)
async def update_alert_rule(
    rule_id: str,
    req: AlertRuleUpdateRequest,
    tenant_id: str = Depends(verify_api_key),
):
    """更新告警规则。"""
    if req.condition_operator is not None and (
        req.condition_operator not in VALID_CONDITION_OPERATORS
    ):
        raise HTTPException(
            status_code=422, detail=f"Invalid condition_operator: {req.condition_operator}"
        )
    if req.severity is not None and req.severity not in VALID_SEVERITIES:
        raise HTTPException(status_code=422, detail=f"Invalid severity: {req.severity}")
    if req.status is not None and req.status not in VALID_RULE_STATUSES:
        raise HTTPException(status_code=422, detail=f"Invalid status: {req.status}")
    db = SessionLocal()
    try:
        row = (
            db.query(SaasAlertRule)
            .filter(SaasAlertRule.id == rule_id, SaasAlertRule.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Alert rule not found")
        if req.name is not None:
            row.name = req.name
        if req.description is not None:
            row.description = req.description
        if req.condition_operator is not None:
            row.condition_operator = req.condition_operator
        if req.threshold_value is not None:
            row.threshold_value = req.threshold_value
        if req.duration_seconds is not None:
            row.duration_seconds = req.duration_seconds
        if req.severity is not None:
            row.severity = req.severity
        if req.status is not None:
            row.status = req.status
        if req.notification_channels is not None:
            row.notification_channels = req.notification_channels
        row.updated_at = datetime.now(UTC).replace(tzinfo=None)
        db.commit()
        db.refresh(row)
        return _rule_to_response(row)
    finally:
        db.close()


@router.delete("/alert-rules/{rule_id}")
async def delete_alert_rule(
    rule_id: str,
    tenant_id: str = Depends(verify_api_key),
):
    """删除告警规则。"""
    db = SessionLocal()
    try:
        row = (
            db.query(SaasAlertRule)
            .filter(SaasAlertRule.id == rule_id, SaasAlertRule.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Alert rule not found")
        db.delete(row)
        db.commit()
        return {"removed": rule_id}
    finally:
        db.close()


@router.get("/alerts", response_model=AlertListResponse)
async def list_alerts(
    tenant_id: str = Depends(verify_api_key),
    status: Optional[str] = Query(None, description="按状态过滤"),
    severity: Optional[str] = Query(None, description="按严重度过滤"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    """告警列表（分页 + 状态过滤）。"""
    if status and status not in VALID_ALERT_STATUSES:
        raise HTTPException(status_code=422, detail=f"Invalid status: {status}")
    if severity and severity not in VALID_SEVERITIES:
        raise HTTPException(status_code=422, detail=f"Invalid severity: {severity}")
    db = SessionLocal()
    try:
        q = db.query(SaasAlert).filter(SaasAlert.tenant_id == tenant_id)
        if status:
            q = q.filter(SaasAlert.status == status)
        if severity:
            q = q.filter(SaasAlert.severity == severity)
        total = q.count()
        rows = q.order_by(SaasAlert.triggered_at.desc()).limit(limit).offset(offset).all()
        return AlertListResponse(
            alerts=[_alert_to_response(r) for r in rows], total=total, limit=limit, offset=offset
        )
    finally:
        db.close()


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: str,
    tenant_id: str = Depends(verify_api_key),
):
    """确认告警。"""
    db = SessionLocal()
    try:
        row = (
            db.query(SaasAlert)
            .filter(SaasAlert.id == alert_id, SaasAlert.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        if row.status != "firing":
            raise HTTPException(
                status_code=409, detail=f"Alert is not firing (status: {row.status})"
            )
        row.status = "acknowledged"
        row.acknowledged_at = datetime.now(UTC).replace(tzinfo=None)
        db.commit()
        db.refresh(row)
        return _alert_to_response(row).model_dump()
    finally:
        db.close()


@router.post("/alerts/{alert_id}/resolve")
async def resolve_alert(
    alert_id: str,
    tenant_id: str = Depends(verify_api_key),
):
    """解决告警。"""
    db = SessionLocal()
    try:
        row = (
            db.query(SaasAlert)
            .filter(SaasAlert.id == alert_id, SaasAlert.tenant_id == tenant_id)
            .first()
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        if row.status == "resolved":
            raise HTTPException(status_code=409, detail="Alert is already resolved")
        row.status = "resolved"
        row.resolved_at = datetime.now(UTC).replace(tzinfo=None)
        db.commit()
        db.refresh(row)
        return _alert_to_response(row).model_dump()
    finally:
        db.close()


@router.post("/alerts/evaluate", response_model=AlertEvaluateResponse)
async def evaluate_alerts(
    tenant_id: str = Depends(verify_api_key),
):
    """触发告警评估（检查活跃规则——对最新指标值做条件判定）。"""
    db = SessionLocal()
    try:
        # 获取活跃规则
        rules = (
            db.query(SaasAlertRule)
            .filter(SaasAlertRule.tenant_id == tenant_id, SaasAlertRule.status == "active")
            .all()
        )

        triggered = []
        for rule in rules:
            # 获取该指标类型的最新值
            latest = (
                db.query(SaasMetric)
                .filter(
                    SaasMetric.tenant_id == tenant_id, SaasMetric.metric_type == rule.metric_type
                )
                .order_by(SaasMetric.timestamp.desc())
                .first()
            )
            if latest is None:
                continue
            # 条件判定
            if _check_condition(latest.value, rule.condition_operator, rule.threshold_value):
                # 检查是否已存在同规则的 firing 告警（去重）
                existing = (
                    db.query(SaasAlert)
                    .filter(
                        SaasAlert.tenant_id == tenant_id,
                        SaasAlert.rule_id == rule.id,
                        SaasAlert.status == "firing",
                    )
                    .first()
                )
                if existing:
                    continue
                alert = SaasAlert(
                    tenant_id=tenant_id,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    metric_type=rule.metric_type,
                    metric_value=latest.value,
                    threshold_value=rule.threshold_value,
                    severity=rule.severity,
                    message=(
                        f"{rule.name}: {rule.metric_type}="
                        f"{latest.value} {rule.condition_operator} "
                        f"{rule.threshold_value}"
                    ),
                )
                db.add(alert)
                triggered.append(alert)

        if triggered:
            db.commit()
            for a in triggered:
                db.refresh(a)

        return AlertEvaluateResponse(
            evaluated_rules=len(rules),
            triggered_alerts=len(triggered),
            alerts=[_alert_to_response(a) for a in triggered],
        )
    finally:
        db.close()
