"""
AlertingEngine — Phase 30.2
阈值告警引擎: 异常检测 + 多通道通知 + 告警静默

与现有模块集成:
- AnalyticsDashboard (Phase 30.1) → 指标数据源
- PerformanceProfiler (Phase 27) → 性能告警
- FP SuppressionEngine (Phase 29) → FPR告警
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class AlertSeverity(StrEnum):
    """告警严重性"""

    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"


class AlertStatus(StrEnum):
    """告警状态"""

    FIRING = "firing"
    RESOLVED = "resolved"
    SILENCED = "silenced"
    ACKNOWLEDGED = "acknowledged"


class AlertChannel(StrEnum):
    """通知通道"""

    LOG = "log"
    WEBHOOK = "webhook"
    CALLBACK = "callback"
    METRIC = "metric"


class ComparisonOp(StrEnum):
    """比较操作符"""

    GT = "gt"
    GE = "ge"
    LT = "lt"
    LE = "le"
    EQ = "eq"
    NE = "ne"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class AlertRule:
    """告警规则"""

    rule_id: str
    name: str
    description: str = ""
    metric_name: str = ""
    comparison: ComparisonOp = ComparisonOp.GT
    threshold: float = 0.0
    severity: AlertSeverity = AlertSeverity.WARNING
    cooldown_seconds: float = 300.0
    enabled: bool = True
    labels: Dict[str, str] = field(default_factory=dict)

    def evaluate(self, value: float) -> bool:
        """评估值是否触发告警"""
        ops = {
            ComparisonOp.GT: lambda v, t: v > t,
            ComparisonOp.GE: lambda v, t: v >= t,
            ComparisonOp.LT: lambda v, t: v < t,
            ComparisonOp.LE: lambda v, t: v <= t,
            ComparisonOp.EQ: lambda v, t: abs(v - t) < 1e-9,
            ComparisonOp.NE: lambda v, t: abs(v - t) >= 1e-9,
        }
        return ops[self.comparison](value, self.threshold)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "metric_name": self.metric_name,
            "comparison": self.comparison.value,
            "threshold": self.threshold,
            "severity": self.severity.value,
            "cooldown_seconds": self.cooldown_seconds,
            "enabled": self.enabled,
        }


@dataclass
class Alert:
    """告警实例"""

    alert_id: str = ""
    rule_id: str = ""
    rule_name: str = ""
    severity: AlertSeverity = AlertSeverity.WARNING
    status: AlertStatus = AlertStatus.FIRING
    metric_name: str = ""
    metric_value: float = 0.0
    threshold: float = 0.0
    message: str = ""
    fired_at: float = 0.0
    resolved_at: float = 0.0
    labels: Dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.alert_id:
            self.alert_id = f"ALT-{uuid.uuid4().hex[:8]}"
        if not self.fired_at:
            self.fired_at = time.time()

    @property
    def duration_s(self) -> float:
        end = self.resolved_at or time.time()
        return end - self.fired_at

    @property
    def is_active(self) -> bool:
        return self.status == AlertStatus.FIRING

    def resolve(self) -> None:
        self.status = AlertStatus.RESOLVED
        self.resolved_at = time.time()

    def acknowledge(self) -> None:
        self.status = AlertStatus.ACKNOWLEDGED

    def silence(self) -> None:
        self.status = AlertStatus.SILENCED

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "status": self.status.value,
            "metric_name": self.metric_name,
            "metric_value": self.metric_value,
            "threshold": self.threshold,
            "message": self.message,
            "fired_at": self.fired_at,
            "duration_s": round(self.duration_s, 2),
            "is_active": self.is_active,
            "labels": self.labels,
        }


@dataclass
class AlertSummary:
    """告警摘要"""

    total_alerts: int = 0
    active_alerts: int = 0
    resolved_alerts: int = 0
    silenced_alerts: int = 0
    by_severity: Dict[str, int] = field(default_factory=dict)
    recent_alerts: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_alerts": self.total_alerts,
            "active_alerts": self.active_alerts,
            "resolved_alerts": self.resolved_alerts,
            "silenced_alerts": self.silenced_alerts,
            "by_severity": self.by_severity,
            "recent_alerts": self.recent_alerts[:10],
        }


# ============================================================
# 默认告警规则
# ============================================================

DEFAULT_ALERT_RULES: List[AlertRule] = [
    # 工具成功率
    AlertRule(
        rule_id="ALR-TOOL-001",
        name="Low tool success rate",
        description="Tool success rate dropped below 50%",
        metric_name="tool_success_rate",
        comparison=ComparisonOp.LT,
        threshold=0.5,
        severity=AlertSeverity.CRITICAL,
        cooldown_seconds=600,
    ),
    AlertRule(
        rule_id="ALR-TOOL-002",
        name="Moderate tool failure",
        description="Tool success rate below 70%",
        metric_name="tool_success_rate",
        comparison=ComparisonOp.LT,
        threshold=0.7,
        severity=AlertSeverity.WARNING,
        cooldown_seconds=300,
    ),
    # 分析时间
    AlertRule(
        rule_id="ALR-PERF-001",
        name="Slow analysis",
        description="Analysis taking longer than 600 seconds",
        metric_name="analysis_duration_s",
        comparison=ComparisonOp.GT,
        threshold=600.0,
        severity=AlertSeverity.WARNING,
        cooldown_seconds=300,
    ),
    AlertRule(
        rule_id="ALR-PERF-002",
        name="Very slow analysis",
        description="Analysis taking longer than 1800 seconds",
        metric_name="analysis_duration_s",
        comparison=ComparisonOp.GT,
        threshold=1800.0,
        severity=AlertSeverity.CRITICAL,
        cooldown_seconds=600,
    ),
    # FPR
    AlertRule(
        rule_id="ALR-FPR-001",
        name="High false positive rate",
        description="FP suppression rate exceeds 60%",
        metric_name="fp_suppression_rate",
        comparison=ComparisonOp.GT,
        threshold=0.6,
        severity=AlertSeverity.WARNING,
        cooldown_seconds=300,
    ),
    # Findings
    AlertRule(
        rule_id="ALR-FIND-001",
        name="Zero findings detected",
        description="No findings detected (possible tool failure)",
        metric_name="findings_count",
        comparison=ComparisonOp.EQ,
        threshold=0.0,
        severity=AlertSeverity.WARNING,
        cooldown_seconds=300,
    ),
    AlertRule(
        rule_id="ALR-FIND-002",
        name="Excessive findings",
        description="Too many findings (possible noise)",
        metric_name="findings_count",
        comparison=ComparisonOp.GT,
        threshold=500.0,
        severity=AlertSeverity.WARNING,
        cooldown_seconds=300,
    ),
    # LLM
    AlertRule(
        rule_id="ALR-LLM-001",
        name="High LLM usage",
        description="Excessive LLM calls in session",
        metric_name="llm_calls",
        comparison=ComparisonOp.GT,
        threshold=100.0,
        severity=AlertSeverity.INFO,
        cooldown_seconds=600,
    ),
]


# ============================================================
# 核心: AlertingEngine
# ============================================================


class AlertingEngine:
    """
    阈值告警引擎

    监控分析指标并在超出阈值时生成告警。
    支持告警静默、确认和自动解决。
    """

    def __init__(
        self,
        rules: Optional[List[AlertRule]] = None,
        custom_rules: Optional[List[AlertRule]] = None,
        max_alerts: int = 500,
    ):
        self._rules: Dict[str, AlertRule] = {}
        for rule in rules or DEFAULT_ALERT_RULES:
            self._rules[rule.rule_id] = rule
        if custom_rules:
            for rule in custom_rules:
                self._rules[rule.rule_id] = rule

        self._alerts: Dict[str, Alert] = {}
        self._last_fired: Dict[str, float] = {}
        self._callbacks: List[Callable[[Alert], None]] = []
        self._silence_rules: Set[str] = set()
        self._max_alerts = max_alerts

    # --- 规则管理 ---

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    def add_rule(self, rule: AlertRule) -> None:
        self._rules[rule.rule_id] = rule

    def remove_rule(self, rule_id: str) -> bool:
        return self._rules.pop(rule_id, None) is not None

    def get_rule(self, rule_id: str) -> Optional[AlertRule]:
        return self._rules.get(rule_id)

    # --- 告警评估 ---

    def evaluate(
        self,
        metric_name: str,
        value: float,
        labels: Optional[Dict[str, str]] = None,
    ) -> List[Alert]:
        """
        评估指标值是否触发告警

        Returns:
            新触发的告警列表
        """
        new_alerts: List[Alert] = []
        now = time.time()

        for rule in self._rules.values():
            if not rule.enabled:
                continue
            if rule.metric_name != metric_name:
                continue
            if rule.rule_id in self._silence_rules:
                continue

            # 检查冷却期
            last = self._last_fired.get(rule.rule_id, 0)
            if now - last < rule.cooldown_seconds:
                continue

            if rule.evaluate(value):
                alert = Alert(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    metric_name=metric_name,
                    metric_value=value,
                    threshold=rule.threshold,
                    message=(
                        f"{rule.name}: {metric_name}={value:.3f} "
                        f"({rule.comparison.value} {rule.threshold})"
                    ),
                    labels={**(labels or {}), **rule.labels},
                )
                self._alerts[alert.alert_id] = alert
                self._last_fired[rule.rule_id] = now
                new_alerts.append(alert)

                # 回调通知
                for cb in self._callbacks:
                    try:
                        cb(alert)
                    except Exception as e:
                        logger.warning("Alert callback failed: %s", e)

                logger.warning(
                    "ALERT [%s] %s: %s",
                    alert.severity.value,
                    alert.rule_name,
                    alert.message,
                )

        # 淘汰旧告警
        if len(self._alerts) > self._max_alerts:
            resolved = [k for k, v in self._alerts.items() if v.status == AlertStatus.RESOLVED]
            for k in resolved[: len(self._alerts) - self._max_alerts]:
                del self._alerts[k]

        return new_alerts

    def evaluate_batch(
        self,
        metrics: Dict[str, float],
    ) -> List[Alert]:
        """批量评估多个指标"""
        all_alerts: List[Alert] = []
        for name, value in metrics.items():
            alerts = self.evaluate(name, value)
            all_alerts.extend(alerts)
        return all_alerts

    # --- 告警管理 ---

    def resolve_alert(self, alert_id: str) -> bool:
        alert = self._alerts.get(alert_id)
        if alert and alert.is_active:
            alert.resolve()
            return True
        return False

    def acknowledge_alert(self, alert_id: str) -> bool:
        alert = self._alerts.get(alert_id)
        if alert:
            alert.acknowledge()
            return True
        return False

    def silence_rule(self, rule_id: str) -> None:
        self._silence_rules.add(rule_id)

    def unsilence_rule(self, rule_id: str) -> None:
        self._silence_rules.discard(rule_id)

    def get_alert(self, alert_id: str) -> Optional[Alert]:
        return self._alerts.get(alert_id)

    def get_active_alerts(self) -> List[Alert]:
        return [a for a in self._alerts.values() if a.status == AlertStatus.FIRING]

    def get_alerts_by_severity(
        self,
        severity: AlertSeverity,
    ) -> List[Alert]:
        return [a for a in self._alerts.values() if a.severity == severity]

    # --- 回调注册 ---

    def register_callback(
        self,
        callback: Callable[[Alert], None],
    ) -> None:
        self._callbacks.append(callback)

    # --- 摘要 ---

    def get_summary(self) -> AlertSummary:
        """获取告警摘要"""
        alerts = list(self._alerts.values())
        active = [a for a in alerts if a.status == AlertStatus.FIRING]
        resolved = [a for a in alerts if a.status == AlertStatus.RESOLVED]
        silenced = [a for a in alerts if a.status == AlertStatus.SILENCED]

        by_severity: Dict[str, int] = {}
        for a in alerts:
            sev = a.severity.value
            by_severity[sev] = by_severity.get(sev, 0) + 1

        recent = sorted(alerts, key=lambda a: a.fired_at, reverse=True)[:10]

        return AlertSummary(
            total_alerts=len(alerts),
            active_alerts=len(active),
            resolved_alerts=len(resolved),
            silenced_alerts=len(silenced),
            by_severity=by_severity,
            recent_alerts=[a.to_dict() for a in recent],
        )

    def get_stats(self) -> Dict[str, Any]:
        """获取引擎统计"""
        return {
            "total_rules": len(self._rules),
            "enabled_rules": sum(1 for r in self._rules.values() if r.enabled),
            "silenced_rules": len(self._silence_rules),
            "total_alerts": len(self._alerts),
            "active_alerts": sum(
                1 for a in self._alerts.values() if a.status == AlertStatus.FIRING
            ),
            "callbacks_registered": len(self._callbacks),
        }

    def resolve_all(self) -> int:
        """解决所有活跃告警"""
        count = 0
        for alert in self._alerts.values():
            if alert.is_active:
                alert.resolve()
                count += 1
        return count
