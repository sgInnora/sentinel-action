"""
高级安全报告生成器
==================

专业级安全报告自动生成能力。

功能:
- 多维度风险评估
- 可视化图表生成
- 攻击链可视化
- 合规报告生成
- 自动化PDF导出
"""

import base64
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class RiskLevel(Enum):
    """风险等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ReportFormat(Enum):
    """报告格式"""

    HTML = "html"
    MARKDOWN = "markdown"
    JSON = "json"
    PDF = "pdf"
    DOCX = "docx"


@dataclass
class Finding:
    """安全发现"""

    title: str
    description: str
    severity: RiskLevel
    cwe_id: str
    cvss_score: float
    location: str
    evidence: str
    remediation: str
    affected_components: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    false_positive_likelihood: str = "low"


@dataclass
class AttackStep:
    """攻击步骤"""

    step_number: int
    technique: str
    description: str
    prerequisites: List[str]
    success_probability: float
    impact: str


@dataclass
class RiskMetrics:
    """风险指标"""

    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    risk_score: float
    exploitability: float
    remediation_effort: str


class RiskCalculator:
    """风险计算器"""

    # CVSS权重
    SEVERITY_WEIGHTS = {
        RiskLevel.CRITICAL: 10.0,
        RiskLevel.HIGH: 7.0,
        RiskLevel.MEDIUM: 4.0,
        RiskLevel.LOW: 1.0,
        RiskLevel.INFO: 0.0,
    }

    # CVSS 3.1基础分数范围
    CVSS_RANGES = {
        (9.0, 10.0): RiskLevel.CRITICAL,
        (7.0, 8.9): RiskLevel.HIGH,
        (4.0, 6.9): RiskLevel.MEDIUM,
        (0.1, 3.9): RiskLevel.LOW,
        (0.0, 0.0): RiskLevel.INFO,
    }

    def calculate_risk_score(self, findings: List[Finding]) -> RiskMetrics:
        """计算风险指标"""
        critical = sum(1 for f in findings if f.severity == RiskLevel.CRITICAL)
        high = sum(1 for f in findings if f.severity == RiskLevel.HIGH)
        medium = sum(1 for f in findings if f.severity == RiskLevel.MEDIUM)
        low = sum(1 for f in findings if f.severity == RiskLevel.LOW)

        # 加权风险分数
        weighted_score = sum(
            self.SEVERITY_WEIGHTS[f.severity] * f.cvss_score / 10 for f in findings
        )

        # 可利用性评分
        exploitability = self._calculate_exploitability(findings)

        # 修复工作量估算
        effort = self._estimate_remediation_effort(findings)

        return RiskMetrics(
            total_findings=len(findings),
            critical_count=critical,
            high_count=high,
            medium_count=medium,
            low_count=low,
            risk_score=min(100, weighted_score),
            exploitability=exploitability,
            remediation_effort=effort,
        )

    def _calculate_exploitability(self, findings: List[Finding]) -> float:
        """计算可利用性"""
        if not findings:
            return 0.0

        # 基于CVSS可利用性向量
        exploitability_scores = []

        for f in findings:
            if f.cvss_score >= 9.0:
                exploitability_scores.append(1.0)
            elif f.cvss_score >= 7.0:
                exploitability_scores.append(0.8)
            elif f.cvss_score >= 4.0:
                exploitability_scores.append(0.5)
            else:
                exploitability_scores.append(0.2)

        return sum(exploitability_scores) / len(exploitability_scores)

    def _estimate_remediation_effort(self, findings: List[Finding]) -> str:
        """估算修复工作量"""
        critical = sum(1 for f in findings if f.severity == RiskLevel.CRITICAL)
        high = sum(1 for f in findings if f.severity == RiskLevel.HIGH)
        medium = sum(1 for f in findings if f.severity == RiskLevel.MEDIUM)

        if critical >= 5 or high >= 10:
            return "Weeks"
        if critical >= 2 or high >= 5:
            return "Days"
        if high >= 2 or medium >= 5:
            return "Hours"
        return "Minutes"


class AttackChainVisualizer:
    """攻击链可视化器"""

    SEVERITY_WEIGHTS = {
        RiskLevel.CRITICAL: 10.0,
        RiskLevel.HIGH: 7.0,
        RiskLevel.MEDIUM: 4.0,
        RiskLevel.LOW: 1.0,
        RiskLevel.INFO: 0.0,
    }

    # MITRE ATT&CK 框架简化映射
    ATTACK_TECHNIQUES = {
        "sqli": "T1190 - Exploit Public-Facing Application",
        "xss": "T1189 - Drive-by Compromise",
        "rce": "T1059 - Command and Scripting Interpreter",
        "file_upload": "T1105 - Ingress Tool Transfer",
        "csrf": "T1200 - Hardware Additions",
        "ssrf": "T1190 - Exploit Public-Facing Application",
        "auth_bypass": "T1078 - Valid Accounts",
        "info_disclosure": "T1048 - Exfiltration Over Alternative Protocol",
    }

    def visualize_attack_chain(self, findings: List[Finding]) -> List[AttackStep]:
        """可视化攻击链"""
        chain = []

        # 按严重性排序
        sorted_findings = sorted(
            findings, key=lambda f: self.SEVERITY_WEIGHTS[f.severity], reverse=True
        )

        step_num = 1
        for finding in sorted_findings[:8]:  # 最多8步
            technique = self._map_to_attack_technique(finding.cwe_id)

            chain.append(
                AttackStep(
                    step_number=step_num,
                    technique=technique,
                    description=finding.title,
                    prerequisites=self._get_prerequisites(step_num),
                    success_probability=self._estimate_success_probability(finding),
                    impact=finding.severity.value,
                )
            )

            step_num += 1

        return chain

    def _map_to_attack_technique(self, cwe_id: str) -> str:
        """映射到ATT&CK技术"""
        # 简化映射
        for key, tech in self.ATTACK_TECHNIQUES.items():
            if key in cwe_id.lower():
                return tech
        return "T0000 - Custom Technique"

    def _get_prerequisites(self, step: int) -> List[str]:
        """获取前置条件"""
        if step == 1:
            return ["Network access to target"]
        return [f"Previous step {step - 1} successful"]

    def _estimate_success_probability(self, finding: Finding) -> float:
        """估算成功率"""
        prob_map = {
            RiskLevel.CRITICAL: 0.9,
            RiskLevel.HIGH: 0.7,
            RiskLevel.MEDIUM: 0.5,
            RiskLevel.LOW: 0.3,
            RiskLevel.INFO: 0.1,
        }
        return prob_map.get(finding.severity, 0.5)


class ComplianceMapper:
    """合规映射器"""

    STANDARDS = {
        "owasp": {"name": "OWASP Top 10 2021", "url": "https://owasp.org/www-project-top-ten/"},
        "pci_dss": {"name": "PCI DSS 4.0", "url": "https://www.pcisecuritystandards.org/"},
        "nist": {
            "name": "NIST SP 800-53",
            "url": "https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final",
        },
        "iso27001": {"name": "ISO/IEC 27001:2022", "url": "https://www.iso.org/standard/27001"},
        "gdpr": {"name": "GDPR", "url": "https://gdpr.eu/"},
    }

    # CWE到合规标准的映射
    CWE_MAPPINGS = {
        "CWE-79": ["owasp", "nist", "iso27001"],  # XSS
        "CWE-89": ["owasp", "pci_dss", "nist"],  # SQL Injection
        "CWE-94": ["owasp", "nist"],  # Code Injection
        "CWE-287": ["owasp", "pci_dss", "iso27001"],  # Auth bypass
        "CWE-22": ["owasp", "nist", "iso27001"],  # Path traversal
        "CWE-327": ["pci_dss", "nist", "iso27001"],  # Weak crypto
    }

    def map_to_compliance(self, findings: List[Finding]) -> Dict[str, List[Dict]]:
        """映射到合规标准"""
        compliance_map = {}

        # 初始化所有标准
        for std_id in self.STANDARDS:
            compliance_map[std_id] = []

        # 映射每个发现
        for finding in findings:
            standards = self.CWE_MAPPINGS.get(finding.cwe_id, [])

            for std_id in standards:
                compliance_map[std_id].append(
                    {
                        "finding": finding.title,
                        "severity": finding.severity.value,
                        "cwe": finding.cwe_id,
                    }
                )

        return compliance_map

    def generate_compliance_summary(self, compliance_map: Dict) -> Dict:
        """生成合规摘要"""
        summary = {}

        for std_id, findings in compliance_map.items():
            standard = self.STANDARDS.get(std_id, {"name": std_id})

            # 计算合规得分
            total = len(findings)
            critical = sum(1 for f in findings if f["severity"] == "critical")
            high = sum(1 for f in findings if f["severity"] == "high")

            if critical > 0:
                status = "Non-Compliant"
            elif high > 0:
                status = "Needs Improvement"
            elif total > 0:
                status = "Partially Compliant"
            else:
                status = "Compliant"

            summary[std_id] = {
                "name": standard["name"],
                "status": status,
                "findings_count": total,
                "url": standard["url"],
            }

        return summary


class ChartGenerator:
    """图表生成器"""

    def generate_risk_distribution_chart(self, metrics: RiskMetrics) -> Dict:
        """生成风险分布图"""
        return {
            "type": "donut",
            "title": "Vulnerability Distribution",
            "data": {
                "labels": ["Critical", "High", "Medium", "Low"],
                "datasets": [
                    {
                        "data": [
                            metrics.critical_count,
                            metrics.high_count,
                            metrics.medium_count,
                            metrics.low_count,
                        ],
                        "backgroundColor": [
                            "#d32f2f",  # Critical - Red
                            "#f57c00",  # High - Orange
                            "#fbc02d",  # Medium - Yellow
                            "#388e3c",  # Low - Green
                        ],
                    }
                ],
            },
        }

    def generate_timeline_chart(self, findings: List[Finding]) -> Dict:
        """生成时间线图"""
        # 按CVSS分数排序
        sorted_findings = sorted(findings, key=lambda f: f.cvss_score, reverse=True)

        return {
            "type": "bar",
            "title": "Findings by CVSS Score",
            "data": {
                "labels": [f.title[:30] for f in sorted_findings[:10]],
                "datasets": [
                    {
                        "label": "CVSS Score",
                        "data": [f.cvss_score for f in sorted_findings[:10]],
                        "backgroundColor": [
                            (
                                "#d32f2f"
                                if f.cvss_score >= 9.0
                                else (
                                    "#f57c00"
                                    if f.cvss_score >= 7.0
                                    else "#fbc02d"
                                    if f.cvss_score >= 4.0
                                    else "#388e3c"
                                )
                            )
                            for f in sorted_findings[:10]
                        ],
                    }
                ],
            },
        }

    def generate_attack_chain_diagram(self, chain: List[AttackStep]) -> Dict:
        """生成攻击链图"""
        steps = []

        for step in chain:
            steps.append(
                {
                    "id": step.step_number,
                    "label": (
                        step.technique.split(" - ")[0]
                        if " - " in step.technique
                        else step.technique
                    ),
                    "description": step.description,
                    "probability": step.success_probability,
                }
            )

        return {"type": "attack_chain", "title": "Attack Chain Visualization", "steps": steps}


class AdvancedReportGenerator:
    """高级报告生成器"""

    def __init__(self) -> None:
        self.risk_calculator = RiskCalculator()
        self.attack_visualizer = AttackChainVisualizer()
        self.compliance_mapper = ComplianceMapper()
        self.chart_generator = ChartGenerator()

    def generate(
        self, findings: List[Finding], target: str, format: ReportFormat = ReportFormat.HTML
    ) -> Dict:
        """生成完整报告"""

        # 1. 计算风险指标
        metrics = self.risk_calculator.calculate_risk_score(findings)

        # 2. 生成攻击链
        attack_chain = self.attack_visualizer.visualize_attack_chain(findings)

        # 3. 映射合规
        compliance_map = self.compliance_mapper.map_to_compliance(findings)
        compliance_summary = self.compliance_mapper.generate_compliance_summary(compliance_map)

        # 4. 生成图表
        charts = [
            self.chart_generator.generate_risk_distribution_chart(metrics),
            self.chart_generator.generate_timeline_chart(findings),
            self.chart_generator.generate_attack_chain_diagram(attack_chain),
        ]

        # 5. 构建报告
        report = {
            "metadata": {
                "target": target,
                "generated_at": datetime.now().isoformat(),
                "report_version": "2.0",
                "format": format.value,
            },
            "executive_summary": self._generate_executive_summary(metrics),
            "risk_metrics": {
                "total_findings": metrics.total_findings,
                "critical": metrics.critical_count,
                "high": metrics.high_count,
                "medium": metrics.medium_count,
                "low": metrics.low_count,
                "risk_score": metrics.risk_score,
                "exploitability": metrics.exploitability,
                "remediation_effort": metrics.remediation_effort,
            },
            "attack_chain": [
                {
                    "step": step.step_number,
                    "technique": step.technique,
                    "description": step.description,
                    "probability": step.success_probability,
                    "impact": step.impact,
                }
                for step in attack_chain
            ],
            "compliance": compliance_summary,
            "findings": [
                {
                    "title": f.title,
                    "description": f.description,
                    "severity": f.severity.value,
                    "cwe": f.cwe_id,
                    "cvss": f.cvss_score,
                    "location": f.location,
                    "remediation": f.remediation,
                }
                for f in findings
            ],
            "charts": charts,
        }

        return report

    def _generate_executive_summary(self, metrics: RiskMetrics) -> Dict:
        """生成执行摘要"""

        # 风险等级
        if metrics.critical_count > 0:
            risk_level = "CRITICAL"
            recommendation = "Immediate action required. Critical vulnerabilities pose severe risk."
        elif metrics.high_count > 3:
            risk_level = "HIGH"
            recommendation = "Urgent remediation recommended. Significant security gaps identified."
        elif metrics.high_count > 0:
            risk_level = "MEDIUM"
            recommendation = "Remediation should be prioritized. Some high-risk issues found."
        else:
            risk_level = "LOW"
            recommendation = "Continue monitoring. Minor security improvements recommended."

        return {
            "risk_level": risk_level,
            "total_issues": metrics.total_findings,
            "summary": recommendation,
            "key_metrics": {
                "risk_score": f"{metrics.risk_score:.1f}/100",
                "exploitability": f"{metrics.exploitability:.1f}/1.0",
                "remediation_effort": metrics.remediation_effort,
            },
        }

    def render_html(self, report: Dict) -> str:
        """渲染HTML报告"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Security Assessment Report - {report["metadata"]["target"]}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #1a237e, #283593); color: white; padding: 30px; margin: -30px -30px 30px -30px; }}
        .risk-critical {{ background: #d32f2f; color: white; padding: 5px 15px; border-radius: 3px; }}
        .risk-high {{ background: #f57c00; color: white; padding: 5px 15px; border-radius: 3px; }}
        .risk-medium {{ background: #fbc02d; color: black; padding: 5px 15px; border-radius: 3px; }}
        .risk-low {{ background: #388e3c; color: white; padding: 5px 15px; border-radius: 3px; }}
        .finding {{ border-left: 4px solid #ccc; padding: 15px; margin: 15px 0; background: #fafafa; }}
        .chart {{ margin: 20px 0; text-align: center; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Security Assessment Report</h1>
            <p>Target: {report["metadata"]["target"]}</p>
            <p>Generated: {report["metadata"]["generated_at"]}</p>
        </div>

        <h2>Executive Summary</h2>
        <div class="finding">
            <h3>Risk Level: <span class="risk-{report["executive_summary"]["risk_level"].lower()}">{
            report["executive_summary"]["risk_level"]
        }</span></h3>
            <p>{report["executive_summary"]["summary"]}</p>
            <p><strong>Total Findings:</strong> {report["executive_summary"]["total_issues"]}</p>
        </div>

        <h2>Risk Metrics</h2>
        <ul>
            <li>Critical: {report["risk_metrics"]["critical"]}</li>
            <li>High: {report["risk_metrics"]["high"]}</li>
            <li>Medium: {report["risk_metrics"]["medium"]}</li>
            <li>Low: {report["risk_metrics"]["low"]}</li>
            <li>Risk Score: {report["risk_metrics"]["risk_score"]}/100</li>
            <li>Exploitability: {report["risk_metrics"]["exploitability"]}/1.0</li>
            <li>Remediation Effort: {report["risk_metrics"]["remediation_effort"]}</li>
        </ul>

        <h2>Attack Chain</h2>
        <ol>
            {
            "".join(
                f"<li><strong>{step['technique']}</strong>: {step['description']} (Success: {step['probability'] * 100:.0f}%)</li>"
                for step in report["attack_chain"]
            )
        }
        </ol>

        <h2>Detailed Findings</h2>
        {
            "".join(
                f'''
        <div class="finding">
            <h3>{f["title"]}</h3>
            <p><span class="risk-{f["severity"]}">{f["severity"].upper()}</span> | CWE-{f["cwe"]} | CVSS: {f["cvss"]}</p>
            <p>{f["description"]}</p>
            <p><strong>Location:</strong> {f["location"]}</p>
            <p><strong>Remediation:</strong> {f["remediation"]}</p>
        </div>
        '''
                for f in report["findings"]
            )
        }

    </div>
</body>
</html>"""
        return html


# 便捷函数
def generate_security_report(findings: List[Finding], target: str, format: str = "html") -> str:
    """便捷函数: 生成安全报告"""
    report_format = (
        ReportFormat(format.lower())
        if format.lower() in [f.value for f in ReportFormat]
        else ReportFormat.HTML
    )

    generator = AdvancedReportGenerator()
    report = generator.generate(findings, target, report_format)

    if format.lower() == "html":
        return generator.render_html(report)
    if format.lower() == "json":
        return json.dumps(report, indent=2)

    return str(report)


def create_finding(
    title: str,
    description: str,
    severity: str,
    cwe_id: str,
    cvss_score: float,
    location: str,
    remediation: str,
) -> Finding:
    """便捷函数: 创建安全发现"""
    severity_enum = (
        RiskLevel(severity.lower())
        if severity.lower() in [s.value for s in RiskLevel]
        else RiskLevel.INFO
    )

    return Finding(
        title=title,
        description=description,
        severity=severity_enum,
        cwe_id=cwe_id,
        cvss_score=cvss_score,
        location=location,
        evidence="",
        remediation=remediation,
    )


__all__ = [
    "RiskLevel",
    "ReportFormat",
    "Finding",
    "AttackStep",
    "RiskMetrics",
    "RiskCalculator",
    "AttackChainVisualizer",
    "ComplianceMapper",
    "ChartGenerator",
    "AdvancedReportGenerator",
    "generate_security_report",
    "create_finding",
]
