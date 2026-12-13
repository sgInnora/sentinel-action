"""
HealthCheckManager — Phase 36
系统健康检查 + SLA监控 + 依赖状态探测

集成点:
- AnalyticsDashboard (Phase 30) → 指标数据源
- AlertingEngine (Phase 30) → 异常告警
- ScanOrchestrator (Phase 33) → 扫描可用性
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class HealthStatus(StrEnum):
    """健康状态"""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    UNKNOWN = "unknown"


class ComponentType(StrEnum):
    """组件类型"""

    DATABASE = "database"
    CACHE = "cache"
    AI_MODEL = "ai_model"
    EXTERNAL_API = "external_api"
    STORAGE = "storage"
    QUEUE = "queue"
    CORE = "core"


class SLAMetric(StrEnum):
    """SLA指标"""

    AVAILABILITY = "availability"
    RESPONSE_TIME = "response_time"
    ERROR_RATE = "error_rate"
    THROUGHPUT = "throughput"


# ============================================================
# 数据模型
# ============================================================


@dataclass
class ComponentHealth:
    """组件健康状态"""

    name: str
    component_type: ComponentType = ComponentType.CORE
    status: HealthStatus = HealthStatus.UNKNOWN
    message: str = ""
    response_time_ms: float = 0.0
    last_check: float = 0.0
    consecutive_failures: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "type": self.component_type.value,
            "status": self.status.value,
            "message": self.message,
            "response_time_ms": round(self.response_time_ms, 2),
            "last_check": self.last_check,
            "consecutive_failures": self.consecutive_failures,
        }


@dataclass
class SLATarget:
    """SLA目标"""

    metric: SLAMetric
    target_value: float
    current_value: float = 0.0
    window_hours: int = 24
    is_met: bool = True

    def evaluate(self) -> bool:
        if self.metric in (SLAMetric.AVAILABILITY, SLAMetric.THROUGHPUT):
            self.is_met = self.current_value >= self.target_value
        else:
            self.is_met = self.current_value <= self.target_value
        return self.is_met

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metric": self.metric.value,
            "target": self.target_value,
            "current": round(self.current_value, 4),
            "window_hours": self.window_hours,
            "is_met": self.is_met,
        }


@dataclass
class HealthReport:
    """健康报告"""

    report_id: str = ""
    overall_status: HealthStatus = HealthStatus.UNKNOWN
    components: List[ComponentHealth] = field(default_factory=list)
    sla_targets: List[SLATarget] = field(default_factory=list)
    total_components: int = 0
    healthy_components: int = 0
    degraded_components: int = 0
    unhealthy_components: int = 0
    uptime_seconds: float = 0.0
    generated_at: str = ""

    def __post_init__(self) -> None:
        if not self.report_id:
            self.report_id = f"HR-{uuid.uuid4().hex[:8]}"
        if not self.generated_at:
            self.generated_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def sla_compliance(self) -> float:
        if not self.sla_targets:
            return 1.0
        met = sum(1 for s in self.sla_targets if s.is_met)
        return met / len(self.sla_targets)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "overall_status": self.overall_status.value,
            "total_components": self.total_components,
            "healthy": self.healthy_components,
            "degraded": self.degraded_components,
            "unhealthy": self.unhealthy_components,
            "sla_compliance": round(self.sla_compliance, 4),
            "uptime_seconds": round(self.uptime_seconds, 2),
            "components": [c.to_dict() for c in self.components],
            "sla_targets": [s.to_dict() for s in self.sla_targets],
            "generated_at": self.generated_at,
        }


# ============================================================
# 核心: HealthCheckManager
# ============================================================


class HealthCheckManager:
    """
    系统健康检查管理器

    注册组件检查函数，定期探测状态，
    生成健康报告和SLA合规评估。
    """

    def __init__(self) -> None:
        self._checks: Dict[str, Dict[str, Any]] = {}
        self._results: Dict[str, ComponentHealth] = {}
        self._sla_targets: List[SLATarget] = []
        self._start_time = time.time()
        self._check_history: List[HealthReport] = []
        self._max_history = 100
        self._max_consecutive_failures = 3

    # --- 组件注册 ---

    def register_check(
        self,
        name: str,
        check_fn: Callable[[], bool],
        component_type: ComponentType = ComponentType.CORE,
        timeout_ms: float = 5000.0,
    ) -> None:
        """注册健康检查函数"""
        self._checks[name] = {
            "fn": check_fn,
            "type": component_type,
            "timeout_ms": timeout_ms,
        }
        self._results[name] = ComponentHealth(
            name=name,
            component_type=component_type,
        )

    def unregister_check(self, name: str) -> bool:
        """取消注册"""
        removed = self._checks.pop(name, None) is not None
        self._results.pop(name, None)
        return removed

    # --- SLA目标 ---

    def add_sla_target(
        self,
        metric: SLAMetric,
        target_value: float,
        window_hours: int = 24,
    ) -> SLATarget:
        """添加SLA目标"""
        target = SLATarget(
            metric=metric,
            target_value=target_value,
            window_hours=window_hours,
        )
        self._sla_targets.append(target)
        return target

    # --- 健康检查 ---

    def check_component(self, name: str) -> ComponentHealth:
        """检查单个组件"""
        if name not in self._checks:
            return ComponentHealth(
                name=name,
                status=HealthStatus.UNKNOWN,
                message="Component not registered",
            )

        check_info = self._checks[name]
        result = self._results[name]
        start = time.monotonic()

        try:
            healthy = check_info["fn"]()
            elapsed = (time.monotonic() - start) * 1000

            if healthy:
                result.status = HealthStatus.HEALTHY
                result.message = "OK"
                result.consecutive_failures = 0
            else:
                result.consecutive_failures += 1
                if result.consecutive_failures >= self._max_consecutive_failures:
                    result.status = HealthStatus.UNHEALTHY
                else:
                    result.status = HealthStatus.DEGRADED
                result.message = f"Check returned false (failures: {result.consecutive_failures})"

            result.response_time_ms = elapsed

        except Exception as e:
            elapsed = (time.monotonic() - start) * 1000
            result.consecutive_failures += 1
            result.status = (
                HealthStatus.UNHEALTHY
                if result.consecutive_failures >= self._max_consecutive_failures
                else HealthStatus.DEGRADED
            )
            result.message = f"Error: {str(e)[:200]}"
            result.response_time_ms = elapsed

        result.last_check = time.time()
        return result

    def check_all(self) -> HealthReport:
        """检查所有注册组件"""
        components: List[ComponentHealth] = []
        for name in self._checks:
            result = self.check_component(name)
            components.append(result)

        # 评估SLA
        for target in self._sla_targets:
            target.evaluate()

        # 统计
        healthy = sum(1 for c in components if c.status == HealthStatus.HEALTHY)
        degraded = sum(1 for c in components if c.status == HealthStatus.DEGRADED)
        unhealthy = sum(1 for c in components if c.status == HealthStatus.UNHEALTHY)

        # 整体状态
        if unhealthy > 0:
            overall = HealthStatus.UNHEALTHY
        elif degraded > 0:
            overall = HealthStatus.DEGRADED
        elif healthy > 0:
            overall = HealthStatus.HEALTHY
        else:
            overall = HealthStatus.UNKNOWN

        report = HealthReport(
            overall_status=overall,
            components=components,
            sla_targets=list(self._sla_targets),
            total_components=len(components),
            healthy_components=healthy,
            degraded_components=degraded,
            unhealthy_components=unhealthy,
            uptime_seconds=time.time() - self._start_time,
        )

        self._check_history.append(report)
        if len(self._check_history) > self._max_history:
            self._check_history = self._check_history[-self._max_history :]

        return report

    def get_component_status(self, name: str) -> Optional[ComponentHealth]:
        """获取组件最近状态"""
        return self._results.get(name)

    def get_history(self, limit: int = 10) -> List[HealthReport]:
        """获取历史报告"""
        return self._check_history[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        """获取健康检查统计"""
        return {
            "registered_components": len(self._checks),
            "sla_targets": len(self._sla_targets),
            "uptime_seconds": round(time.time() - self._start_time, 2),
            "total_checks": len(self._check_history),
            "components": {name: result.status.value for name, result in self._results.items()},
        }

    def is_healthy(self) -> bool:
        """快速健康检查"""
        if not self._results:
            return True
        return all(
            r.status in (HealthStatus.HEALTHY, HealthStatus.UNKNOWN) for r in self._results.values()
        )

    def update_sla_metric(
        self,
        metric: SLAMetric,
        value: float,
    ) -> None:
        """更新SLA指标当前值"""
        for target in self._sla_targets:
            if target.metric == metric:
                target.current_value = value
                target.evaluate()
