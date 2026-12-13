"""SaaS DB Models — dialect-agnostic (SQLite + PostgreSQL compatible)."""

from __future__ import annotations

import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.sql import func

from src.api.services.saas_db import SaasBase


def _uuid_str() -> str:
    return str(uuid.uuid4())


class SaasScan(SaasBase):
    __tablename__ = "saas_scans"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), index=True, nullable=False)
    user_id = Column(Integer, nullable=True)
    file_name = Column(String(500), nullable=False)
    file_hash = Column(String(64))
    file_size = Column(Integer)
    file_format = Column(String(20))
    s3_key = Column(String(500))
    tier = Column(String(5), nullable=False)
    strategy = Column(String(50), default="STANDARD_STATIC")
    status = Column(String(20), default="pending", index=True)
    findings_count = Column(Integer, default=0)
    tools_total = Column(Integer, default=0)
    tools_succeeded = Column(Integer, default=0)
    duration_seconds = Column(Float)
    error_message = Column(Text)
    # AGENT/L3 tier 自然语言深度报告 (LLM agent final_report / full_scan security_report.md)
    final_report = Column(Text)
    # Top1 ASPM: full_scan vuln lifecycle snapshot (JSON)
    vuln_lifecycle_json = Column(JSON)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    started_at = Column(DateTime(timezone=True))
    completed_at = Column(DateTime(timezone=True))
    __table_args__ = (Index("idx_saas_scans_tenant_status", "tenant_id", "status"),)


class SaasFinding(SaasBase):
    __tablename__ = "saas_findings"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    scan_id = Column(String(36), ForeignKey("saas_scans.id", ondelete="CASCADE"), nullable=False)
    tenant_id = Column(String(36), nullable=False, index=True)
    title = Column(String(500), nullable=False)
    severity = Column(String(10), nullable=False, index=True)
    description = Column(Text)
    file_path = Column(String(1000))
    line_start = Column(Integer)
    cwe_id = Column(String(20))
    masvs_category = Column(String(30))
    tool_name = Column(String(100), nullable=False)
    confidence = Column(Float, default=0.0)
    ai_explanation = Column(Text)
    fix_suggestion = Column(Text)
    attack_scenario = Column(Text)
    sarif_json = Column(JSON)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    __table_args__ = (Index("idx_saas_findings_scan", "scan_id"),)


class SaasFile(SaasBase):
    """Uploaded file metadata, tenant-scoped (replaces the in-memory _files dict).

    Cross-tenant isolation: every query filters by tenant_id, and SHA-256 dedup
    is per-tenant — one tenant's upload never reveals another tenant's file id
    or lets them enumerate/read foreign files.
    """

    __tablename__ = "saas_files"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), index=True, nullable=False)
    file_name = Column(String(500), nullable=False)
    file_size = Column(Integer, default=0)
    file_format = Column(String(20))
    sha256 = Column(String(64), index=True)
    status = Column(String(20), default="uploaded")
    disk_path = Column(String(1000))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    __table_args__ = (Index("idx_saas_files_tenant_hash", "tenant_id", "sha256"),)


class SaasApiKey(SaasBase):
    __tablename__ = "saas_api_keys"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    user_id = Column(Integer, nullable=True)
    key_hash = Column(String(64), nullable=False, unique=True)
    key_prefix = Column(String(12))
    name = Column(String(100))
    scopes = Column(JSON, default=lambda: ["scan:read", "scan:write"])
    is_active = Column(Boolean, default=True)
    last_used_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class SaasQuota(SaasBase):
    __tablename__ = "saas_quotas"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, unique=True)
    plan = Column(String(20), nullable=False, default="free")
    scans_limit = Column(Integer, nullable=False, default=100)
    scans_used = Column(Integer, default=0)
    credits_limit = Column(Integer, default=0)
    credits_used = Column(Integer, default=0)
    period_start = Column(DateTime(timezone=True), server_default=func.now())
    period_end = Column(DateTime(timezone=True), server_default=func.now())
    stripe_sub_id = Column(String(100))


class WebhookIdempotency(SaasBase):
    """Tracks processed webhook events to prevent double-processing.

    Providers (Stripe, future PayPal) may retry webhook delivery on 5xx /
    network errors. We dedupe by event_id which is provider-unique
    (e.g., Stripe evt_xxx). PK + DB-level UNIQUE catches concurrent races.
    response_body is cached so duplicate retries get the same response.
    """

    __tablename__ = "webhook_idempotency"
    event_id = Column(String(255), primary_key=True)
    provider = Column(String(50), nullable=False, default="stripe")
    event_type = Column(String(100), nullable=False)
    response_status = Column(Integer, default=200)
    response_body = Column(JSON)
    processed_at = Column(DateTime(timezone=True), server_default=func.now())
    tenant_id = Column(String(36), nullable=True, index=True)
    __table_args__ = (Index("idx_webhook_processed_at", "processed_at"),)


class SaasNotification(SaasBase):
    """【c449 新增】通知数据模型——通知系统 API 化（P0）。

    存储用户通知（扫描完成/发现高危/配额告警/系统事件等）。
    前端已有 NotificationContext + uiSlice（Redux）——本表为后端持久化层。
    """

    __tablename__ = "saas_notifications"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    user_id = Column(String(36), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    message = Column(Text, nullable=False, default="")
    notification_type = Column(String(20), nullable=False, default="info")
    # 枚举: success | error | warning | info | default（与前端 NotificationType 对齐）
    category = Column(String(50), nullable=True)
    # 分类: scan_completed | finding_high | quota_warning | system_event | ...
    link = Column(String(500), nullable=True)
    is_read = Column(Boolean, default=False, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    read_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index("ix_saas_notifications_tenant_user_created", "tenant_id", "user_id", "created_at"),
        Index("ix_saas_notifications_tenant_user_unread", "tenant_id", "user_id", "is_read"),
    )


class SaasWebhook(SaasBase):
    """【c455 新增】Webhook 配置持久化数据模型——Webhook 集成 API 化（P1）。

    持久化 webhook 注册配置（URL/事件类型/密钥/租户归属）。
    修复前: WebhookManager 使用内存存储——重启后 webhook 配置丢失。
    修复后: webhook 配置持久化到数据库——重启后不丢失。
    """

    __tablename__ = "saas_webhooks"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    webhook_id = Column(String(36), nullable=False, unique=True, index=True)
    url = Column(String(500), nullable=False)
    events = Column(JSON, default=list)
    secret = Column(String(200), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    __table_args__ = (Index("ix_saas_webhooks_tenant_active", "tenant_id", "is_active"),)


class SaasWebhookDeliveryLog(SaasBase):
    """【c475 新增】Webhook 投递日志持久化数据模型——WebhookManager 投递日志持久化（P2）。

    持久化 webhook 投递日志到数据库（查询效率高——支持分页/过滤）。
    修复前: WebhookManager 投递日志为内存态（list append）——服务重启后丢失。
    修复后: 投递日志持久化到数据库——重启后不丢失——支持历史查询/审计。
    """

    __tablename__ = "saas_webhook_delivery_logs"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    webhook_id = Column(String(36), nullable=False, index=True)
    event = Column(String(64), nullable=False)
    url = Column(String(500), nullable=False)
    status_code = Column(Integer, nullable=True)
    success = Column(Boolean, default=False)
    error = Column(Text, nullable=True)
    attempt = Column(Integer, default=1)
    delivered_at = Column(DateTime(timezone=True), server_default=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_saas_webhook_delivery_logs_tenant_webhook", "tenant_id", "webhook_id"),
        Index("ix_saas_webhook_delivery_logs_delivered_at", "delivered_at"),
    )


class SaasAuditLog(SaasBase):
    """【c457 新增】审计日志数据模型——审计日志 API 化（P2 / Phase 3 第 1 项）。

    持久化审计日志事件到数据库（查询效率高——支持分页/过滤/导出）。
    修复前: AuditLogger 仅文件持久化（JSONL append-only）——查询效率低。
    修复后: 双写（文件 + 数据库）——文件用于外部采集器转发（ELK/Loki）
    ——数据库用于 API 查询/导出/合规报告生成。
    """

    __tablename__ = "saas_audit_logs"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    user_id = Column(String(36), nullable=True, index=True)
    category = Column(String(20), nullable=False, index=True)
    # 枚举: auth | access | analysis | admin | security | ai
    event = Column(String(100), nullable=False, index=True)
    severity = Column(String(20), nullable=False, default="info")
    # 枚举: info | warning | critical
    details = Column(JSON, nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(500), nullable=True)
    resource = Column(String(500), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_saas_audit_logs_tenant_category_created", "tenant_id", "category", "created_at"),
        Index("ix_saas_audit_logs_tenant_severity_created", "tenant_id", "severity", "created_at"),
        Index("ix_saas_audit_logs_tenant_event_created", "tenant_id", "event", "created_at"),
    )


class SaasTeamMember(SaasBase):
    """【c458 新增】团队成员数据模型——团队协作 API 化（P2 / Phase 3 第 2 项）。

    持久化团队成员关系（租户-用户-角色）。
    角色枚举: owner | admin | member | viewer（与 RBAC RoleName 对齐）。
    """

    __tablename__ = "saas_team_members"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    user_id = Column(String(36), nullable=False, index=True)
    email = Column(String(255), nullable=False, index=True)
    name = Column(String(100), nullable=True)
    role = Column(String(20), nullable=False, default="member")
    # 枚举: owner | admin | member | viewer
    is_active = Column(Boolean, default=True)
    invited_by = Column(String(36), nullable=True)
    joined_at = Column(DateTime(timezone=True), server_default=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_saas_team_members_tenant_user", "tenant_id", "user_id"),
        Index("ix_saas_team_members_tenant_role", "tenant_id", "role"),
        Index("ix_saas_team_members_tenant_active", "tenant_id", "is_active"),
    )


class SaasTeamInvite(SaasBase):
    """【c458 新增】团队邀请数据模型——团队协作 API 化（P2 / Phase 3 第 2 项）。

    持久化团队邀请（邀请码-邮箱-角色-状态）。
    状态枚举: pending | accepted | rejected | expired | cancelled。
    """

    __tablename__ = "saas_team_invites"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    invite_code = Column(String(64), nullable=False, unique=True, index=True)
    email = Column(String(255), nullable=False, index=True)
    role = Column(String(20), nullable=False, default="member")
    # 枚举: admin | member | viewer（owner 不可通过邀请分配）
    status = Column(String(20), nullable=False, default="pending")
    # 枚举: pending | accepted | rejected | expired | cancelled
    invited_by = Column(String(36), nullable=True)
    invited_by_email = Column(String(255), nullable=True)
    message = Column(Text, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    accepted_at = Column(DateTime(timezone=True), nullable=True)
    accepted_by_user_id = Column(String(36), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_saas_team_invites_tenant_status", "tenant_id", "status"),
        Index("ix_saas_team_invites_tenant_email", "tenant_id", "email"),
    )


class SaasMetric(SaasBase):
    """【c461 新增】监控指标数据模型——实时监控/告警 API 化（P1）。

    持久化监控指标数据点（时序数据）。
    指标类型: system.cpu | system.memory | system.disk | system.network |
              scan.active | scan.queued | api.requests | api.errors |
              quota.usage | tenant.active_users
    """

    __tablename__ = "saas_metrics"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    metric_type = Column(String(50), nullable=False, index=True)
    metric_name = Column(String(100), nullable=False)
    value = Column(Float, nullable=False)
    unit = Column(String(20), nullable=True)
    labels = Column(JSON, nullable=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_saas_metrics_tenant_type_timestamp", "tenant_id", "metric_type", "timestamp"),
    )


class SaasAlertRule(SaasBase):
    """【c461 新增】告警规则数据模型——实时监控/告警 API 化（P1）。

    持久化告警规则（阈值条件 + 通知配置）。
    条件操作符: gt | lt | gte | lte | eq
    状态枚举: active | inactive
    """

    __tablename__ = "saas_alert_rules"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    description = Column(Text, nullable=True)
    metric_type = Column(String(50), nullable=False, index=True)
    condition_operator = Column(String(10), nullable=False, default="gt")
    # 枚举: gt | lt | gte | lte | eq
    threshold_value = Column(Float, nullable=False)
    duration_seconds = Column(Integer, nullable=False, default=60)
    severity = Column(String(20), nullable=False, default="warning")
    # 枚举: info | warning | critical
    status = Column(String(20), nullable=False, default="active")
    # 枚举: active | inactive
    notification_channels = Column(JSON, nullable=True)
    # 通知渠道: ["webhook", "email", "notification"]
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_saas_alert_rules_tenant_status", "tenant_id", "status"),
        Index("ix_saas_alert_rules_tenant_metric", "tenant_id", "metric_type"),
    )


class SaasAlert(SaasBase):
    """【c461 新增】告警记录数据模型——实时监控/告警 API 化（P1）。

    持久化告警触发记录。
    状态枚举: firing | acknowledged | resolved
    """

    __tablename__ = "saas_alerts"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    rule_id = Column(String(36), nullable=False, index=True)
    rule_name = Column(String(100), nullable=False)
    metric_type = Column(String(50), nullable=False, index=True)
    metric_value = Column(Float, nullable=False)
    threshold_value = Column(Float, nullable=False)
    severity = Column(String(20), nullable=False, default="warning")
    status = Column(String(20), nullable=False, default="firing")
    # 枚举: firing | acknowledged | resolved
    message = Column(Text, nullable=True)
    triggered_at = Column(DateTime(timezone=True), server_default=func.now())
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    acknowledged_by = Column(String(36), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_saas_alerts_tenant_status", "tenant_id", "status"),
        Index("ix_saas_alerts_tenant_severity", "tenant_id", "severity"),
        Index("ix_saas_alerts_tenant_triggered", "tenant_id", "triggered_at"),
    )


class SaasSubscription(SaasBase):
    """【c467 新增】订阅数据模型——Stripe 计费集成（P3 / Phase 4: 补充功能）。

    持久化订阅关系（租户-计划-Stripe 客户/订阅映射）。
    状态枚举: trialing | active | past_due | canceled | incomplete | incomplete_expired | unpaid
    """

    __tablename__ = "saas_subscriptions"
    id = Column(String(36), primary_key=True, default=_uuid_str)
    tenant_id = Column(String(36), nullable=False, index=True)
    plan = Column(String(50), nullable=False, default="free")
    # 枚举: free | starter | professional | enterprise
    status = Column(String(30), nullable=False, default="active")
    # 枚举: trialing | active | past_due | canceled | incomplete | incomplete_expired | unpaid
    stripe_customer_id = Column(String(100), nullable=True, index=True)
    stripe_subscription_id = Column(String(100), nullable=True, index=True)
    stripe_price_id = Column(String(100), nullable=True)
    current_period_start = Column(DateTime(timezone=True), nullable=True)
    current_period_end = Column(DateTime(timezone=True), nullable=True)
    cancel_at_period_end = Column(Boolean, default=False)
    canceled_at = Column(DateTime(timezone=True), nullable=True)
    trial_end = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_saas_subscriptions_tenant_status", "tenant_id", "status"),
        Index("ix_saas_subscriptions_stripe_customer", "stripe_customer_id"),
    )
