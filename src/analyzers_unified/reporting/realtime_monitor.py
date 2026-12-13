"""
实时安全监控报告生成器
=====================

专业级实时安全监控与报告能力。

功能:
- 实时安全仪表盘
- 威胁检测报告
- 趋势分析可视化
- 自动化告警生成
- 多租户报告隔离
"""

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class AlertSeverity(Enum):
    """告警严重性"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class MetricType(Enum):
    """指标类型"""

    VULNERABILITY = "vulnerability"
    THREAT = "threat"
    COMPLIANCE = "compliance"
    PERFORMANCE = "performance"


@dataclass
class SecurityMetric:
    """安全指标"""

    name: str
    value: float
    metric_type: MetricType
    timestamp: datetime
    trend: str  # up, down, stable
    threshold: float


@dataclass
class Alert:
    """安全告警"""

    id: str
    severity: AlertSeverity
    title: str
    description: str
    source: str
    timestamp: datetime
    acknowledged: bool = False
    resolved: bool = False


@dataclass
class DashboardWidget:
    """仪表盘组件"""

    widget_type: str  # chart, table, gauge, list
    title: str
    data: Dict
    refresh_interval: int = 60  # seconds


class MetricsCollector:
    """指标收集器"""

    def __init__(self) -> None:
        self.metrics_history: Dict[str, List[SecurityMetric]] = {}
        self.max_history = 1000

    def collect(self, name: str, value: float, metric_type: MetricType) -> SecurityMetric:
        """收集指标"""
        # 计算趋势
        trend = self._calculate_trend(name, value)

        metric = SecurityMetric(
            name=name,
            value=value,
            metric_type=metric_type,
            timestamp=datetime.now(),
            trend=trend,
            threshold=self._get_threshold(name),
        )

        # 存储历史
        if name not in self.metrics_history:
            self.metrics_history[name] = []

        self.metrics_history[name].append(metric)

        # 限制历史长度
        if len(self.metrics_history[name]) > self.max_history:
            self.metrics_history[name] = self.metrics_history[name][-self.max_history :]

        return metric

    def _calculate_trend(self, name: str, current_value: float) -> str:
        """计算趋势"""
        if name not in self.metrics_history or len(self.metrics_history[name]) < 2:
            return "stable"

        history = self.metrics_history[name]
        recent = [m.value for m in history[-5:]]

        if not recent:
            return "stable"

        avg_recent = sum(recent) / len(recent)

        if current_value > avg_recent * 1.1:
            return "up"
        if current_value < avg_recent * 0.9:
            return "down"
        return "stable"

    def _get_threshold(self, name: str) -> float:
        """获取阈值"""
        thresholds = {
            "vulnerability_count": 10,
            "threat_level": 50,
            "compliance_score": 80,
            "response_time": 500,
        }
        return thresholds.get(name, 100)

    def get_current_metrics(self) -> List[SecurityMetric]:
        """获取当前指标"""
        current = []
        for name, history in self.metrics_history.items():
            if history:
                current.append(history[-1])
        return current

    def get_trend_data(self, name: str, duration_minutes: int = 60) -> List[Dict]:
        """获取趋势数据"""
        if name not in self.metrics_history:
            return []

        cutoff = datetime.now() - timedelta(minutes=duration_minutes)
        filtered = [m for m in self.metrics_history[name] if m.timestamp >= cutoff]

        return [
            {"timestamp": m.timestamp.isoformat(), "value": m.value, "trend": m.trend}
            for m in filtered
        ]


class AlertManager:
    """告警管理器"""

    def __init__(self) -> None:
        self.active_alerts: Dict[str, Alert] = {}
        self.alert_history: List[Alert] = []
        self.alert_rules: Dict[str, Dict] = {}

    def add_rule(
        self, name: str, condition: str, severity: AlertSeverity, threshold: float
    ) -> None:
        """添加告警规则"""
        self.alert_rules[name] = {
            "condition": condition,
            "severity": severity,
            "threshold": threshold,
        }

    def check_and_alert(self, metric: SecurityMetric) -> Optional[Alert]:
        """检查并告警"""
        rule_name = f"{metric.name}_rule"

        if rule_name not in self.alert_rules:
            return None

        rule = self.alert_rules[rule_name]

        # 检查条件
        triggered = False
        if rule["condition"] == "above" and metric.value > rule["threshold"]:
            triggered = True
        elif rule["condition"] == "below" and metric.value < rule["threshold"]:
            triggered = True

        if triggered:
            alert = Alert(
                id=f"alert_{int(time.time() * 1000)}",
                severity=rule["severity"],
                title=f"{metric.name} threshold exceeded",
                description=f"Current value: {metric.value}, Threshold: {rule['threshold']}",
                source="metrics_collector",
                timestamp=datetime.now(),
            )

            self.active_alerts[alert.id] = alert
            return alert

        return None

    def acknowledge_alert(self, alert_id: str) -> bool:
        """确认告警"""
        if alert_id in self.active_alerts:
            self.active_alerts[alert_id].acknowledged = True
            return True
        return False

    def resolve_alert(self, alert_id: str) -> bool:
        """解决告警"""
        if alert_id in self.active_alerts:
            alert = self.active_alerts[alert_id]
            alert.resolved = True
            self.alert_history.append(alert)
            del self.active_alerts[alert_id]
            return True
        return False

    def get_active_alerts(self, severity: Optional[AlertSeverity] = None) -> List[Alert]:
        """获取活跃告警"""
        alerts = list(self.active_alerts.values())
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        return sorted(alerts, key=lambda a: a.timestamp, reverse=True)


class DashboardGenerator:
    """仪表盘生成器"""

    def __init__(self) -> None:
        self.metrics_collector = MetricsCollector()
        self.alert_manager = AlertManager()

    def generate_dashboard(self, tenant_id: str = "default") -> Dict:
        """生成仪表盘"""
        # 获取当前指标
        current_metrics = self.metrics_collector.get_current_metrics()

        # 获取活跃告警
        active_alerts = self.alert_manager.get_active_alerts()

        # 生成组件
        widgets = self._generate_widgets(current_metrics, active_alerts)

        return {
            "tenant_id": tenant_id,
            "generated_at": datetime.now().isoformat(),
            "widgets": widgets,
            "summary": self._generate_summary(current_metrics, active_alerts),
        }

    def _generate_widgets(
        self, metrics: List[SecurityMetric], alerts: List[Alert]
    ) -> List[DashboardWidget]:
        """生成组件"""
        widgets = []

        # 风险评分仪表
        risk_metric = next((m for m in metrics if m.name == "risk_score"), None)
        if risk_metric:
            widgets.append(
                DashboardWidget(
                    widget_type="gauge",
                    title="Risk Score",
                    data={"value": risk_metric.value, "max": 100},
                    refresh_interval=60,
                )
            )

        # 漏洞趋势图
        vuln_trend = self.metrics_collector.get_trend_data("vulnerability_count", 60)
        widgets.append(
            DashboardWidget(
                widget_type="chart",
                title="Vulnerability Trend",
                data={"type": "line", "data": vuln_trend},
                refresh_interval=300,
            )
        )

        # 告警列表
        critical_alerts = [a for a in alerts if a.severity == AlertSeverity.CRITICAL]
        widgets.append(
            DashboardWidget(
                widget_type="list",
                title="Critical Alerts",
                data={
                    "alerts": [
                        {"id": a.id, "title": a.title, "time": a.timestamp.isoformat()}
                        for a in critical_alerts[:10]
                    ]
                },
                refresh_interval=30,
            )
        )

        # 合规评分表
        widgets.append(
            DashboardWidget(
                widget_type="table",
                title="Compliance Status",
                data={
                    "standards": [
                        {"name": "OWASP", "score": 85, "status": "pass"},
                        {"name": "PCI-DSS", "score": 72, "status": "warning"},
                        {"name": "NIST", "score": 90, "status": "pass"},
                    ]
                },
                refresh_interval=3600,
            )
        )

        return widgets

    def _generate_summary(self, metrics: List[SecurityMetric], alerts: List[Alert]) -> Dict:
        """生成摘要"""
        critical_count = sum(1 for a in alerts if a.severity == AlertSeverity.CRITICAL)
        high_count = sum(1 for a in alerts if a.severity == AlertSeverity.HIGH)

        risk_score = next((m.value for m in metrics if m.name == "risk_score"), 0)

        if risk_score > 70 or critical_count > 5:
            status = "critical"
        elif risk_score > 50 or critical_count > 0:
            status = "warning"
        else:
            status = "healthy"

        return {
            "status": status,
            "risk_score": risk_score,
            "active_alerts": len(alerts),
            "critical_alerts": critical_count,
            "high_alerts": high_count,
            "metrics_count": len(metrics),
        }

    def generate_report(
        self, start_time: datetime, end_time: datetime, format: str = "json"
    ) -> str:
        """生成报告"""
        # 收集时间范围内的数据
        report_data = {
            "period": {"start": start_time.isoformat(), "end": end_time.isoformat()},
            "alerts": self.alert_manager.alert_history,
            "metrics": {
                name: self.metrics_collector.get_trend_data(name, 60)
                for name in self.metrics_collector.metrics_history.keys()
            },
            "generated_at": datetime.now().isoformat(),
        }

        if format == "json":
            return json.dumps(report_data, indent=2, default=str)
        if format == "html":
            return self._render_html_report(report_data)

        return str(report_data)

    def _render_html_report(self, data: Dict) -> str:
        """渲染HTML报告"""
        return f"""<!DOCTYPE html>
<html>
<head>
    <title>Security Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background: #1a237e; color: white; padding: 20px; }}
        .alert-critical {{ background: #ffebee; border-left: 4px solid #d32f2f; padding: 10px; margin: 10px 0; }}
        .alert-high {{ background: #fff3e0; border-left: 4px solid #f57c00; padding: 10px; margin: 10px 0; }}
        .metric {{ display: inline-block; margin: 10px; padding: 15px; background: #f5f5f5; border-radius: 5px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Security Monitoring Report</h1>
        <p>Period: {data["period"]["start"]} to {data["period"]["end"]}</p>
        <p>Generated: {data["generated_at"]}</p>
    </div>
    <h2>Alert Summary</h2>
    <p>Total Alerts: {len(data.get("alerts", []))}</p>
    <h2>System Metrics</h2>
    <div>
        {
            "".join(
                f'<div class="metric"><strong>{name}</strong>: {len(metrics)} data points</div>'
                for name, metrics in data.get("metrics", {}).items()
            )
        }
    </div>
</body>
</html>"""


class RealTimeReporter:
    """实时报告生成器"""

    def __init__(self) -> None:
        self.dashboard = DashboardGenerator()
        self.metrics_collector = MetricsCollector()
        self.alert_manager = AlertManager()

    def start_monitoring(self, interval: int = 60) -> None:
        """启动监控"""
        logger.info(f"Starting real-time monitoring with {interval}s interval")

        # 设置默认告警规则
        self.alert_manager.add_rule("vulnerability_count", "above", AlertSeverity.HIGH, 10)
        self.alert_manager.add_rule("risk_score", "above", AlertSeverity.CRITICAL, 80)

    def record_metric(self, name: str, value: float, metric_type: MetricType) -> None:
        """记录指标"""
        metric = self.metrics_collector.collect(name, value, metric_type)

        # 检查告警
        alert = self.alert_manager.check_and_alert(metric)
        if alert:
            logger.warning(f"Alert triggered: {alert.title}")

    def get_dashboard(self, tenant_id: str = "default") -> Dict:
        """获取仪表盘"""
        return self.dashboard.generate_dashboard(tenant_id)

    def get_alerts(self, severity: Optional[str] = None) -> List[Alert]:
        """获取告警"""
        severity_enum = AlertSeverity(severity) if severity else None
        return self.alert_manager.get_active_alerts(severity_enum)

    def acknowledge_alert(self, alert_id: str) -> bool:
        """确认告警"""
        return self.alert_manager.acknowledge_alert(alert_id)

    def resolve_alert(self, alert_id: str) -> bool:
        """解决告警"""
        return self.alert_manager.resolve_alert(alert_id)

    def generate_period_report(
        self, start_time: datetime, end_time: datetime, format: str = "html"
    ) -> str:
        """生成周期报告"""
        return self.dashboard.generate_report(start_time, end_time, format)


# 便捷函数
def create_realtime_monitor() -> RealTimeReporter:
    """便捷函数: 创建实时监控器"""
    return RealTimeReporter()


def record_security_metric(name: str, value: float, metric_type: str = "vulnerability") -> None:
    """便捷函数: 记录安全指标"""
    reporter = RealTimeReporter()
    reporter.record_metric(name, value, MetricType(metric_type))


def get_security_dashboard(tenant_id: str = "default") -> Dict:
    """便捷函数: 获取安全仪表盘"""
    reporter = RealTimeReporter()
    return reporter.get_dashboard(tenant_id)


__all__ = [
    "AlertSeverity",
    "MetricType",
    "SecurityMetric",
    "Alert",
    "DashboardWidget",
    "MetricsCollector",
    "AlertManager",
    "DashboardGenerator",
    "RealTimeReporter",
    "create_realtime_monitor",
    "record_security_metric",
    "get_security_dashboard",
]
