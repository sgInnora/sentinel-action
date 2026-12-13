"""
AnalyticsDashboard — Phase 30.1
分析质量仪表盘: 会话追踪 + 质量指标 + 趋势分析

与现有模块集成:
- MetricsExporter (iter61) → Prometheus指标
- PerformanceProfiler (Phase 27) → 瓶颈分析
- AccuracyBenchmark (Phase 28) → 准确度指标
- FP SuppressionEngine (Phase 29) → FPR指标
"""

from __future__ import annotations

import json
import logging
import statistics
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


# ============================================================
# 枚举
# ============================================================


class SessionStatus(StrEnum):
    """分析会话状态"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class MetricType(StrEnum):
    """指标类型"""

    COUNTER = "counter"
    GAUGE = "gauge"
    HISTOGRAM = "histogram"
    SUMMARY = "summary"


class QualityLevel(StrEnum):
    """质量等级"""

    EXCELLENT = "excellent"  # >90%
    GOOD = "good"  # 70-90%
    FAIR = "fair"  # 50-70%
    POOR = "poor"  # <50%


# ============================================================
# 数据模型
# ============================================================


@dataclass
class MetricPoint:
    """单个指标数据点"""

    name: str
    value: float
    metric_type: MetricType = MetricType.GAUGE
    labels: Dict[str, str] = field(default_factory=dict)
    timestamp: float = 0.0

    def __post_init__(self) -> None:
        if self.timestamp == 0.0:
            self.timestamp = time.time()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "value": self.value,
            "type": self.metric_type.value,
            "labels": self.labels,
            "timestamp": self.timestamp,
        }


@dataclass
class AnalysisSession:
    """分析会话记录"""

    session_id: str = ""
    target_name: str = ""
    target_format: str = ""
    strategy: str = ""
    status: SessionStatus = SessionStatus.PENDING
    start_time: float = 0.0
    end_time: float = 0.0
    findings_count: int = 0
    tools_used: int = 0
    tools_succeeded: int = 0
    tools_failed: int = 0
    tools_timed_out: int = 0
    fp_suppressed: int = 0
    confirmed_findings: int = 0
    total_tool_time_ms: float = 0.0
    llm_calls: int = 0
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.session_id:
            self.session_id = f"SES-{uuid.uuid4().hex[:12]}"

    @property
    def duration_s(self) -> float:
        if self.end_time and self.start_time:
            return self.end_time - self.start_time
        return 0.0

    @property
    def tool_success_rate(self) -> float:
        total = self.tools_succeeded + self.tools_failed + self.tools_timed_out
        if total == 0:
            return 0.0
        return self.tools_succeeded / total

    @property
    def effective_findings(self) -> int:
        return max(0, self.findings_count - self.fp_suppressed)

    @property
    def quality_level(self) -> QualityLevel:
        rate = self.tool_success_rate
        if rate >= 0.9:
            return QualityLevel.EXCELLENT
        if rate >= 0.7:
            return QualityLevel.GOOD
        if rate >= 0.5:
            return QualityLevel.FAIR
        return QualityLevel.POOR

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "target_name": self.target_name,
            "target_format": self.target_format,
            "strategy": self.strategy,
            "status": self.status.value,
            "duration_s": round(self.duration_s, 2),
            "findings_count": self.findings_count,
            "effective_findings": self.effective_findings,
            "fp_suppressed": self.fp_suppressed,
            "confirmed_findings": self.confirmed_findings,
            "tools_used": self.tools_used,
            "tool_success_rate": round(self.tool_success_rate, 3),
            "quality_level": self.quality_level.value,
            "llm_calls": self.llm_calls,
            "errors": self.errors[:5],
        }


@dataclass
class TrendData:
    """趋势数据"""

    metric_name: str
    values: List[float] = field(default_factory=list)
    timestamps: List[float] = field(default_factory=list)

    @property
    def latest(self) -> float:
        return self.values[-1] if self.values else 0.0

    @property
    def mean(self) -> float:
        return statistics.mean(self.values) if self.values else 0.0

    @property
    def trend_direction(self) -> str:
        """趋势方向: up/down/stable"""
        if len(self.values) < 2:
            return "stable"
        recent = self.values[-3:] if len(self.values) >= 3 else self.values
        if recent[-1] > recent[0] * 1.05:
            return "up"
        if recent[-1] < recent[0] * 0.95:
            return "down"
        return "stable"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metric_name": self.metric_name,
            "latest": self.latest,
            "mean": round(self.mean, 3),
            "trend": self.trend_direction,
            "data_points": len(self.values),
        }


@dataclass
class DashboardSnapshot:
    """仪表盘快照"""

    generated_at: str = ""
    active_sessions: int = 0
    completed_sessions: int = 0
    failed_sessions: int = 0
    total_findings: int = 0
    total_fp_suppressed: int = 0
    avg_tool_success_rate: float = 0.0
    avg_duration_s: float = 0.0
    quality_distribution: Dict[str, int] = field(default_factory=dict)
    trends: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    recent_sessions: List[Dict[str, Any]] = field(default_factory=list)
    alerts: List[Dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.generated_at:
            self.generated_at = datetime.now(UTC).isoformat(timespec="seconds")

    @property
    def overall_quality(self) -> QualityLevel:
        if self.avg_tool_success_rate >= 0.9:
            return QualityLevel.EXCELLENT
        if self.avg_tool_success_rate >= 0.7:
            return QualityLevel.GOOD
        if self.avg_tool_success_rate >= 0.5:
            return QualityLevel.FAIR
        return QualityLevel.POOR

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "overall_quality": self.overall_quality.value,
            "active_sessions": self.active_sessions,
            "completed_sessions": self.completed_sessions,
            "failed_sessions": self.failed_sessions,
            "total_findings": self.total_findings,
            "total_fp_suppressed": self.total_fp_suppressed,
            "avg_tool_success_rate": round(self.avg_tool_success_rate, 3),
            "avg_duration_s": round(self.avg_duration_s, 2),
            "quality_distribution": self.quality_distribution,
            "trends": self.trends,
            "recent_sessions": self.recent_sessions[:10],
            "alerts": self.alerts,
        }


# ============================================================
# 核心: AnalyticsDashboard
# ============================================================


class AnalyticsDashboard:
    """
    分析质量仪表盘

    追踪分析会话、质量指标和趋势,
    为持续改进提供数据支撑。
    """

    def __init__(self, max_sessions: int = 1000) -> None:
        self._sessions: Dict[str, AnalysisSession] = {}
        self._metrics: Dict[str, List[MetricPoint]] = {}
        self._trends: Dict[str, TrendData] = {}
        self._max_sessions = max_sessions

    # --- 会话管理 ---

    def start_session(
        self,
        target_name: str,
        target_format: str = "",
        strategy: str = "",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AnalysisSession:
        """开始新分析会话"""
        session = AnalysisSession(
            target_name=target_name,
            target_format=target_format,
            strategy=strategy,
            status=SessionStatus.RUNNING,
            start_time=time.time(),
            metadata=metadata or {},
        )
        self._sessions[session.session_id] = session

        # 淘汰旧会话
        if len(self._sessions) > self._max_sessions:
            oldest_id = min(
                self._sessions,
                key=lambda k: self._sessions[k].start_time,
            )
            del self._sessions[oldest_id]

        return session

    def end_session(
        self,
        session_id: str,
        status: SessionStatus = SessionStatus.COMPLETED,
        findings_count: int = 0,
        tools_used: int = 0,
        tools_succeeded: int = 0,
        tools_failed: int = 0,
        tools_timed_out: int = 0,
        fp_suppressed: int = 0,
        confirmed_findings: int = 0,
        llm_calls: int = 0,
        errors: Optional[List[str]] = None,
    ) -> Optional[AnalysisSession]:
        """结束分析会话"""
        session = self._sessions.get(session_id)
        if not session:
            return None

        session.status = status
        session.end_time = time.time()
        session.findings_count = findings_count
        session.tools_used = tools_used
        session.tools_succeeded = tools_succeeded
        session.tools_failed = tools_failed
        session.tools_timed_out = tools_timed_out
        session.fp_suppressed = fp_suppressed
        session.confirmed_findings = confirmed_findings
        session.llm_calls = llm_calls
        if errors:
            session.errors = errors

        # 更新趋势
        self._update_trends(session)

        return session

    def get_session(self, session_id: str) -> Optional[AnalysisSession]:
        return self._sessions.get(session_id)

    # --- 指标记录 ---

    def record_metric(
        self,
        name: str,
        value: float,
        metric_type: MetricType = MetricType.GAUGE,
        labels: Optional[Dict[str, str]] = None,
    ) -> MetricPoint:
        """记录指标数据点"""
        point = MetricPoint(
            name=name,
            value=value,
            metric_type=metric_type,
            labels=labels or {},
        )
        if name not in self._metrics:
            self._metrics[name] = []
        self._metrics[name].append(point)

        # 限制每个指标的历史点数
        if len(self._metrics[name]) > 500:
            self._metrics[name] = self._metrics[name][-500:]

        return point

    def get_metric(self, name: str) -> List[MetricPoint]:
        return self._metrics.get(name, [])

    def get_metric_latest(self, name: str) -> Optional[float]:
        points = self._metrics.get(name, [])
        return points[-1].value if points else None

    # --- 趋势分析 ---

    def get_trend(self, metric_name: str) -> Optional[TrendData]:
        return self._trends.get(metric_name)

    # --- 仪表盘快照 ---

    def get_snapshot(self) -> DashboardSnapshot:
        """生成仪表盘快照"""
        sessions = list(self._sessions.values())
        active = [s for s in sessions if s.status == SessionStatus.RUNNING]
        completed = [s for s in sessions if s.status == SessionStatus.COMPLETED]
        failed = [s for s in sessions if s.status == SessionStatus.FAILED]

        # 质量分布
        quality_dist: Dict[str, int] = {}
        for s in completed:
            q = s.quality_level.value
            quality_dist[q] = quality_dist.get(q, 0) + 1

        # 平均值
        success_rates = [s.tool_success_rate for s in completed if s.tools_used > 0]
        durations = [s.duration_s for s in completed if s.duration_s > 0]
        total_findings = sum(s.findings_count for s in completed)
        total_fp = sum(s.fp_suppressed for s in completed)

        # 趋势
        trend_dict = {k: v.to_dict() for k, v in self._trends.items()}

        # 最近会话
        recent = sorted(sessions, key=lambda s: s.start_time, reverse=True)[:10]

        return DashboardSnapshot(
            active_sessions=len(active),
            completed_sessions=len(completed),
            failed_sessions=len(failed),
            total_findings=total_findings,
            total_fp_suppressed=total_fp,
            avg_tool_success_rate=(statistics.mean(success_rates) if success_rates else 0.0),
            avg_duration_s=(statistics.mean(durations) if durations else 0.0),
            quality_distribution=quality_dist,
            trends=trend_dict,
            recent_sessions=[s.to_dict() for s in recent],
        )

    # --- 统计 ---

    def get_stats(self) -> Dict[str, Any]:
        """获取仪表盘统计"""
        sessions = list(self._sessions.values())
        return {
            "total_sessions": len(sessions),
            "active_sessions": sum(1 for s in sessions if s.status == SessionStatus.RUNNING),
            "completed_sessions": sum(1 for s in sessions if s.status == SessionStatus.COMPLETED),
            "failed_sessions": sum(1 for s in sessions if s.status == SessionStatus.FAILED),
            "total_metrics": sum(len(v) for v in self._metrics.values()),
            "metric_names": sorted(self._metrics.keys()),
            "trend_count": len(self._trends),
        }

    # --- 导出 ---

    def export_json(self, path: str) -> str:
        """导出仪表盘数据到JSON"""
        snapshot = self.get_snapshot()
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(snapshot.to_dict(), f, indent=2, ensure_ascii=False)
        return str(out)

    def export_prometheus(self) -> str:
        """导出为Prometheus text format"""
        lines = [
            "# Innora-Sentinel Analytics Dashboard Metrics",
            f"# Generated at {datetime.now(UTC).isoformat()}",
            "",
        ]

        snapshot = self.get_snapshot()

        # Gauges
        lines.append("# HELP sentinel_active_sessions Active analysis sessions")
        lines.append("# TYPE sentinel_active_sessions gauge")
        lines.append(f"sentinel_active_sessions {snapshot.active_sessions}")
        lines.append("")

        lines.append("# HELP sentinel_completed_sessions Completed sessions total")
        lines.append("# TYPE sentinel_completed_sessions counter")
        lines.append(f"sentinel_completed_sessions {snapshot.completed_sessions}")
        lines.append("")

        lines.append("# HELP sentinel_total_findings Total findings detected")
        lines.append("# TYPE sentinel_total_findings counter")
        lines.append(f"sentinel_total_findings {snapshot.total_findings}")
        lines.append("")

        lines.append("# HELP sentinel_fp_suppressed False positives suppressed")
        lines.append("# TYPE sentinel_fp_suppressed counter")
        lines.append(f"sentinel_fp_suppressed {snapshot.total_fp_suppressed}")
        lines.append("")

        lines.append("# HELP sentinel_tool_success_rate Average tool success rate")
        lines.append("# TYPE sentinel_tool_success_rate gauge")
        lines.append(f"sentinel_tool_success_rate {snapshot.avg_tool_success_rate:.3f}")
        lines.append("")

        # Quality distribution
        for level, count in snapshot.quality_distribution.items():
            lines.append(f'sentinel_quality_distribution{{level="{level}"}} {count}')

        return "\n".join(lines)

    # --- 内部方法 ---

    def _update_trends(self, session: AnalysisSession) -> None:
        """更新趋势数据"""
        ts = session.end_time or time.time()

        trend_updates = {
            "tool_success_rate": session.tool_success_rate,
            "findings_count": float(session.findings_count),
            "duration_s": session.duration_s,
            "fp_suppressed": float(session.fp_suppressed),
        }

        for name, value in trend_updates.items():
            if name not in self._trends:
                self._trends[name] = TrendData(metric_name=name)
            self._trends[name].values.append(value)
            self._trends[name].timestamps.append(ts)

            # 限制趋势历史
            if len(self._trends[name].values) > 100:
                self._trends[name].values = self._trends[name].values[-100:]
                self._trends[name].timestamps = self._trends[name].timestamps[-100:]
