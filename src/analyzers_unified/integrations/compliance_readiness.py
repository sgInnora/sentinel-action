"""
Compliance Readiness — 合规就绪框架
======================================

对标: Veracode SOC2/ISO27001/FedRAMP, Snyk SOC2/GDPR, Checkmarx SOC2/ISO27001
目标: 为SOC2/GDPR/FedRAMP/ISO27001认证做准备
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class ComplianceFramework(StrEnum):
    SOC2 = "soc2"
    GDPR = "gdpr"
    FEDRAMP = "fedramp"
    ISO27001 = "iso27001"
    PCI_DSS = "pci_dss"
    HIPAA = "hipaa"
    CSA_STAR = "csa_star"
    NIST_800_53 = "nist_800_53"


class ControlStatus(StrEnum):
    NOT_STARTED = "not_started"
    IN_PROGRESS = "in_progress"
    IMPLEMENTED = "implemented"
    VERIFIED = "verified"
    GAP = "gap"


class ControlCategory(StrEnum):
    ACCESS_CONTROL = "access_control"
    AUDIT_LOGGING = "audit_logging"
    DATA_ENCRYPTION = "data_encryption"
    INCIDENT_RESPONSE = "incident_response"
    NETWORK_SECURITY = "network_security"
    VULNERABILITY_MANAGEMENT = "vulnerability_management"
    CHANGE_MANAGEMENT = "change_management"
    DATA_RETENTION = "data_retention"
    THIRD_PARTY = "third_party"
    PHYSICAL_SECURITY = "physical_security"
    BUSINESS_CONTINUITY = "business_continuity"
    RISK_ASSESSMENT = "risk_assessment"


@dataclass
class Control:
    control_id: str
    framework: ComplianceFramework
    category: ControlCategory
    title: str
    description: str
    status: ControlStatus = ControlStatus.NOT_STARTED
    evidence: list[str] = field(default_factory=list)
    owner: str = ""
    due_date: str = ""
    last_updated: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    notes: str = ""


@dataclass
class ComplianceGap:
    control_id: str
    framework: ComplianceFramework
    description: str
    severity: str = "medium"
    remediation: str = ""
    estimated_effort: str = ""


class ComplianceReadinessManager:
    """合规就绪管理器"""

    def __init__(self) -> None:
        self.controls: dict[str, Control] = {}
        self.gaps: list[ComplianceGap] = []

    def add_control(self, control: Control) -> bool:
        self.controls[control.control_id] = control
        return True

    def get_control(self, control_id: str) -> Control | None:
        return self.controls.get(control_id)

    def update_control_status(
        self, control_id: str, status: ControlStatus, evidence: list[str] | None = None
    ) -> bool:
        control = self.controls.get(control_id)
        if not control:
            return False
        control.status = status
        control.last_updated = datetime.now(UTC).isoformat()
        if evidence:
            control.evidence.extend(evidence)
        return True

    def list_controls(
        self,
        framework: ComplianceFramework | None = None,
        category: ControlCategory | None = None,
        status: ControlStatus | None = None,
    ) -> list[Control]:
        controls = list(self.controls.values())
        if framework:
            controls = [c for c in controls if c.framework == framework]
        if category:
            controls = [c for c in controls if c.category == category]
        if status:
            controls = [c for c in controls if c.status == status]
        return controls

    def identify_gaps(self) -> list[ComplianceGap]:
        """识别合规差距"""
        self.gaps = []
        for control in self.controls.values():
            if control.status in (ControlStatus.NOT_STARTED, ControlStatus.GAP):
                self.gaps.append(
                    ComplianceGap(
                        control_id=control.control_id,
                        framework=control.framework,
                        description=f"{control.title}: {control.description}",
                        severity=(
                            "high"
                            if control.framework
                            in (ComplianceFramework.SOC2, ComplianceFramework.FEDRAMP)
                            else "medium"
                        ),
                        remediation=f"Implement {control.title}",
                    )
                )
            elif control.status == ControlStatus.IN_PROGRESS:
                self.gaps.append(
                    ComplianceGap(
                        control_id=control.control_id,
                        framework=control.framework,
                        description=f"{control.title}: In progress, needs completion",
                        severity="medium",
                        remediation=f"Complete implementation of {control.title}",
                    )
                )
        return self.gaps

    def get_readiness_score(self, framework: ComplianceFramework | None = None) -> float:
        """获取就绪分数 (0-100)"""
        controls = self.list_controls(framework=framework)
        if not controls:
            return 0.0
        scores = {
            ControlStatus.VERIFIED: 100,
            ControlStatus.IMPLEMENTED: 75,
            ControlStatus.IN_PROGRESS: 40,
            ControlStatus.NOT_STARTED: 0,
            ControlStatus.GAP: 0,
        }
        total = sum(scores[c.status] for c in controls)
        return round(total / len(controls), 1)

    def get_readiness_report(self) -> dict:
        """获取就绪报告"""
        frameworks = {}
        for fw in ComplianceFramework:
            controls = self.list_controls(framework=fw)
            if controls:
                frameworks[fw.value] = {
                    "total_controls": len(controls),
                    "verified": sum(1 for c in controls if c.status == ControlStatus.VERIFIED),
                    "implemented": sum(
                        1 for c in controls if c.status == ControlStatus.IMPLEMENTED
                    ),
                    "in_progress": sum(
                        1 for c in controls if c.status == ControlStatus.IN_PROGRESS
                    ),
                    "not_started": sum(
                        1 for c in controls if c.status == ControlStatus.NOT_STARTED
                    ),
                    "readiness_score": self.get_readiness_score(fw),
                }

        gaps = self.identify_gaps()
        return {
            "overall_readiness": self.get_readiness_score(),
            "by_framework": frameworks,
            "total_controls": len(self.controls),
            "total_gaps": len(gaps),
            "gaps_by_severity": {
                "critical": sum(1 for g in gaps if g.severity == "critical"),
                "high": sum(1 for g in gaps if g.severity == "high"),
                "medium": sum(1 for g in gaps if g.severity == "medium"),
                "low": sum(1 for g in gaps if g.severity == "low"),
            },
            "generated_at": datetime.now(UTC).isoformat(),
        }

    def generate_remediation_plan(self) -> list[dict]:
        """生成修复计划"""
        gaps = self.identify_gaps()
        plan = []
        for gap in sorted(
            gaps, key=lambda g: {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(g.severity, 4)
        ):
            plan.append(
                {
                    "control_id": gap.control_id,
                    "framework": gap.framework.value,
                    "description": gap.description,
                    "severity": gap.severity,
                    "remediation": gap.remediation,
                    "estimated_effort": gap.estimated_effort or "TBD",
                }
            )
        return plan

    @classmethod
    def load_default(cls) -> ComplianceReadinessManager:
        """加载默认合规控制"""
        mgr = cls()

        soc2_controls = [
            (
                "SOC2-CC1",
                ControlCategory.ACCESS_CONTROL,
                "Access Control",
                "Logical and physical access controls implemented",
            ),
            (
                "SOC2-CC2",
                ControlCategory.AUDIT_LOGGING,
                "Audit Logging",
                "Comprehensive audit logging of all actions",
            ),
            (
                "SOC2-CC3",
                ControlCategory.DATA_ENCRYPTION,
                "Data Encryption",
                "Encryption at rest and in transit",
            ),
            (
                "SOC2-CC4",
                ControlCategory.INCIDENT_RESPONSE,
                "Incident Response",
                "Incident response plan and procedures",
            ),
            (
                "SOC2-CC5",
                ControlCategory.NETWORK_SECURITY,
                "Network Security",
                "Network security controls and monitoring",
            ),
            (
                "SOC2-CC6",
                ControlCategory.VULNERABILITY_MANAGEMENT,
                "Vulnerability Management",
                "Regular vulnerability scanning and remediation",
            ),
            (
                "SOC2-CC7",
                ControlCategory.CHANGE_MANAGEMENT,
                "Change Management",
                "Formal change management process",
            ),
            (
                "SOC2-CC8",
                ControlCategory.DATA_RETENTION,
                "Data Retention",
                "Data retention and disposal policies",
            ),
            (
                "SOC2-CC9",
                ControlCategory.THIRD_PARTY,
                "Third Party Risk",
                "Vendor risk assessment program",
            ),
            (
                "SOC2-CC10",
                ControlCategory.BUSINESS_CONTINUITY,
                "Business Continuity",
                "BC/DR plan and testing",
            ),
        ]
        for cid, cat, title, desc in soc2_controls:
            mgr.add_control(
                Control(
                    cid,
                    ComplianceFramework.SOC2,
                    cat,
                    title,
                    desc,
                    status=(
                        ControlStatus.IMPLEMENTED
                        if cat
                        in (
                            ControlCategory.ACCESS_CONTROL,
                            ControlCategory.AUDIT_LOGGING,
                            ControlCategory.DATA_ENCRYPTION,
                        )
                        else ControlStatus.IN_PROGRESS
                    ),
                )
            )

        gdpr_controls = [
            (
                "GDPR-1",
                ControlCategory.DATA_RETENTION,
                "Data Subject Rights",
                "Right to access, rectify, erase, portability",
            ),
            (
                "GDPR-2",
                ControlCategory.DATA_ENCRYPTION,
                "Data Protection by Design",
                "Privacy by design and default",
            ),
            (
                "GDPR-3",
                ControlCategory.THIRD_PARTY,
                "Data Processing Agreements",
                "DPA with all processors",
            ),
            (
                "GDPR-4",
                ControlCategory.RISK_ASSESSMENT,
                "DPIA",
                "Data Protection Impact Assessment",
            ),
            (
                "GDPR-5",
                ControlCategory.INCIDENT_RESPONSE,
                "Breach Notification",
                "72-hour breach notification process",
            ),
        ]
        for cid, cat, title, desc in gdpr_controls:
            mgr.add_control(
                Control(
                    cid,
                    ComplianceFramework.GDPR,
                    cat,
                    title,
                    desc,
                    status=ControlStatus.IN_PROGRESS,
                )
            )

        iso_controls = [
            (
                "ISO-1",
                ControlCategory.RISK_ASSESSMENT,
                "Risk Assessment",
                "Information security risk assessment",
            ),
            (
                "ISO-2",
                ControlCategory.ACCESS_CONTROL,
                "Access Management",
                "Access control policy and procedures",
            ),
            ("ISO-3", ControlCategory.DATA_ENCRYPTION, "Cryptography", "Cryptographic controls"),
            (
                "ISO-4",
                ControlCategory.PHYSICAL_SECURITY,
                "Physical Security",
                "Secure areas and equipment",
            ),
            (
                "ISO-5",
                ControlCategory.INCIDENT_RESPONSE,
                "Incident Management",
                "Incident management process",
            ),
        ]
        for cid, cat, title, desc in iso_controls:
            mgr.add_control(
                Control(
                    cid,
                    ComplianceFramework.ISO27001,
                    cat,
                    title,
                    desc,
                    status=ControlStatus.NOT_STARTED,
                )
            )

        fedramp_controls = [
            (
                "FR-1",
                ControlCategory.ACCESS_CONTROL,
                "AC-2 Account Management",
                "Account management controls",
            ),
            ("FR-2", ControlCategory.AUDIT_LOGGING, "AU-2 Audit Events", "Audit event recording"),
            (
                "FR-3",
                ControlCategory.DATA_ENCRYPTION,
                "SC-13 Cryptographic Protection",
                "FIPS-validated cryptography",
            ),
            (
                "FR-4",
                ControlCategory.INCIDENT_RESPONSE,
                "IR-4 Incident Handling",
                "Incident handling procedures",
            ),
            (
                "FR-5",
                ControlCategory.RISK_ASSESSMENT,
                "RA-3 Risk Assessment",
                "Security risk assessment",
            ),
        ]
        for cid, cat, title, desc in fedramp_controls:
            mgr.add_control(
                Control(
                    cid,
                    ComplianceFramework.FEDRAMP,
                    cat,
                    title,
                    desc,
                    status=ControlStatus.NOT_STARTED,
                )
            )

        return mgr
