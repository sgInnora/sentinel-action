"""
Status Page — 状态页面
========================

对标: status.veracode.com, status.snyk.io
目标: 公开服务状态页面，展示系统健康和事件历史
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path


logger = logging.getLogger(__name__)


class ServiceStatus(StrEnum):
    OPERATIONAL = "operational"
    DEGRADED = "degraded"
    PARTIAL_OUTAGE = "partial_outage"
    MAJOR_OUTAGE = "major_outage"
    MAINTENANCE = "maintenance"


class IncidentStatus(StrEnum):
    INVESTIGATING = "investigating"
    IDENTIFIED = "identified"
    MONITORING = "monitoring"
    RESOLVED = "resolved"
    SCHEDULED = "scheduled"


class IncidentSeverity(StrEnum):
    MINOR = "minor"
    MAJOR = "major"
    CRITICAL = "critical"
    MAINTENANCE = "maintenance"


@dataclass
class Service:
    service_id: str
    name: str
    description: str = ""
    status: ServiceStatus = ServiceStatus.OPERATIONAL


@dataclass
class IncidentUpdate:
    timestamp: str
    status: IncidentStatus
    message: str


@dataclass
class Incident:
    incident_id: str
    title: str
    severity: IncidentSeverity
    status: IncidentStatus = IncidentStatus.INVESTIGATING
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    resolved_at: str = ""
    affected_services: list[str] = field(default_factory=list)
    updates: list[IncidentUpdate] = field(default_factory=list)

    def add_update(self, status: IncidentStatus, message: str) -> None:
        self.updates.append(
            IncidentUpdate(
                timestamp=datetime.now(UTC).isoformat(),
                status=status,
                message=message,
            )
        )
        self.status = status
        self.updated_at = datetime.now(UTC).isoformat()
        if status == IncidentStatus.RESOLVED:
            self.resolved_at = datetime.now(UTC).isoformat()


class StatusPageManager:
    """状态页面管理器"""

    def __init__(self) -> None:
        self.services: dict[str, Service] = {}
        self.incidents: dict[str, Incident] = {}

    def add_service(self, service: Service) -> bool:
        self.services[service.service_id] = service
        return True

    def get_service(self, service_id: str) -> Service | None:
        return self.services.get(service_id)

    def update_service_status(self, service_id: str, status: ServiceStatus) -> bool:
        service = self.services.get(service_id)
        if not service:
            return False
        service.status = status
        return True

    def create_incident(
        self, title: str, severity: IncidentSeverity, affected_services: list[str]
    ) -> Incident:
        incident_id = f"INC-{len(self.incidents) + 1:04d}"
        incident = Incident(
            incident_id=incident_id,
            title=title,
            severity=severity,
            affected_services=affected_services,
        )
        incident.add_update(IncidentStatus.INVESTIGATING, "Investigating the issue")
        self.incidents[incident_id] = incident
        return incident

    def get_incident(self, incident_id: str) -> Incident | None:
        return self.incidents.get(incident_id)

    def update_incident(self, incident_id: str, status: IncidentStatus, message: str) -> bool:
        incident = self.incidents.get(incident_id)
        if not incident:
            return False
        incident.add_update(status, message)
        if status == IncidentStatus.RESOLVED:
            for sid in incident.affected_services:
                self.update_service_status(sid, ServiceStatus.OPERATIONAL)
        return True

    def get_active_incidents(self) -> list[Incident]:
        return [i for i in self.incidents.values() if i.status != IncidentStatus.RESOLVED]

    def get_recent_incidents(self, days: int = 30) -> list[Incident]:
        cutoff = datetime.now(UTC) - timedelta(days=days)
        return [i for i in self.incidents.values() if datetime.fromisoformat(i.created_at) > cutoff]

    def get_overall_status(self) -> ServiceStatus:
        """获取整体状态"""
        if not self.services:
            return ServiceStatus.OPERATIONAL
        statuses = [s.status for s in self.services.values()]
        if any(s == ServiceStatus.MAJOR_OUTAGE for s in statuses):
            return ServiceStatus.MAJOR_OUTAGE
        if any(s == ServiceStatus.PARTIAL_OUTAGE for s in statuses):
            return ServiceStatus.PARTIAL_OUTAGE
        if any(s == ServiceStatus.DEGRADED for s in statuses):
            return ServiceStatus.DEGRADED
        if any(s == ServiceStatus.MAINTENANCE for s in statuses):
            return ServiceStatus.MAINTENANCE
        return ServiceStatus.OPERATIONAL

    def generate_uptime_data(self, days: int = 90) -> list[dict]:
        """生成正常运行时间数据"""
        data = []
        for i in range(days):
            date = datetime.now(UTC) - timedelta(days=days - i)
            data.append(
                {
                    "date": date.strftime("%Y-%m-%d"),
                    "uptime_pct": 99.9,
                    "status": "operational",
                }
            )
        return data

    def generate_html(self) -> str:
        """生成状态页面HTML"""
        overall = self.get_overall_status()
        services_html = ""
        for s in self.services.values():
            color = {
                ServiceStatus.OPERATIONAL: "#3fb950",
                ServiceStatus.DEGRADED: "#d29922",
                ServiceStatus.PARTIAL_OUTAGE: "#db6d28",
                ServiceStatus.MAJOR_OUTAGE: "#f85149",
                ServiceStatus.MAINTENANCE: "#58a6ff",
            }.get(s.status, "#8b949e")
            services_html += f'<div class="service"><span class="status-dot" style="background:{color}"></span>{s.name}</div>'

        incidents_html = ""
        active = self.get_active_incidents()
        recent = self.get_recent_incidents(30)
        for inc in active + recent:
            incidents_html += f'<div class="incident"><strong>{inc.title}</strong> <span class="severity {inc.severity.value}">{inc.severity.value}</span> <span class="status">{inc.status.value}</span></div>'

        overall_color = {
            ServiceStatus.OPERATIONAL: "#3fb950",
            ServiceStatus.DEGRADED: "#d29922",
            ServiceStatus.PARTIAL_OUTAGE: "#db6d28",
            ServiceStatus.MAJOR_OUTAGE: "#f85149",
            ServiceStatus.MAINTENANCE: "#58a6ff",
        }.get(overall, "#8b949e")

        return f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>Innora-Sentinel Status</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }}
.container {{ max-width: 800px; margin: 0 auto; padding: 20px; }}
.header {{ text-align: center; padding: 40px 0; }}
.overall-status {{ display: inline-block; padding: 12px 24px; border-radius: 6px; font-size: 1.2rem; font-weight: 600; background: {overall_color}22; color: {overall_color}; }}
.services {{ margin: 30px 0; }}
.service {{ display: flex; align-items: center; padding: 12px; border: 1px solid #30363d; border-radius: 6px; margin-bottom: 8px; }}
.status-dot {{ width: 10px; height: 10px; border-radius: 50%; margin-right: 12px; }}
.incidents {{ margin-top: 30px; }}
.incident {{ padding: 12px; border: 1px solid #30363d; border-radius: 6px; margin-bottom: 8px; }}
.severity {{ padding: 2px 8px; border-radius: 4px; font-size: 0.8rem; margin-left: 8px; }}
.severity.minor {{ background: #d2992222; color: #d29922; }}
.severity.major {{ background: #db6d2822; color: #db6d28; }}
.severity.critical {{ background: #f8514922; color: #f85149; }}
.severity.maintenance {{ background: #58a6ff22; color: #58a6ff; }}
.status {{ float: right; color: #8b949e; font-size: 0.9rem; }}
footer {{ margin-top: 40px; text-align: center; color: #8b949e; font-size: 0.85rem; }}
</style></head><body>
<div class="container">
<div class="header"><h1>Innora-Sentinel Status</h1><div class="overall-status">{overall.value.upper()}</div></div>
<div class="services">{services_html}</div>
<div class="incidents"><h2>Incidents</h2>{incidents_html}</div>
<footer>© {datetime.now(UTC).year} Innora</footer>
</div></body></html>"""

    def save_html(self, file_path: str) -> None:
        Path(file_path).parent.mkdir(parents=True, exist_ok=True)
        Path(file_path).write_text(self.generate_html())

    @classmethod
    def load_default(cls) -> StatusPageManager:
        """加载默认服务配置"""
        mgr = cls()
        services = [
            Service("api", "API Service", "REST API for security analysis"),
            Service("scan", "Scan Engine", "Binary and source code scanning"),
            Service("dashboard", "Dashboard", "Web dashboard"),
            Service("reports", "Report Generation", "SARIF/HTML/PDF reports"),
            Service("webhooks", "Webhook Delivery", "Event notifications"),
        ]
        for s in services:
            mgr.add_service(s)
        return mgr
