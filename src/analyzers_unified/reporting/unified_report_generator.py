#!/usr/bin/env python3
"""
Unified Report Generator
========================

A unified reporting system that aggregates findings from various analysis tools
(Static, Dynamic, AI) and produces standardized reports in multiple formats
(JSON, HTML, PDF, Markdown).

Features:
- SARIF export support (Standardized format)
- MASVS compliance matrix
- Interactive HTML reports
- Executive summary generation
- Custom templating support
"""

import json
import logging
import os
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union


# Configure logging
logger = logging.getLogger(__name__)


class ReportFormat(Enum):
    JSON = "json"
    HTML = "html"
    PDF = "pdf"
    MARKDOWN = "markdown"
    SARIF = "sarif"


@dataclass
class Vulnerability:
    """Standardized Vulnerability Model"""

    id: str
    title: str
    description: str
    severity: str  # Critical, High, Medium, Low, Info
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    masvs_id: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None
    remediation: Optional[str] = None
    evidence: Optional[str] = None
    tool_name: str = "UnifiedAnalyzer"


@dataclass
class ReportMetadata:
    """Report Metadata"""

    report_id: str
    target_name: str
    target_version: Optional[str] = None
    scan_date: str = field(default_factory=lambda: datetime.now().isoformat())
    duration_seconds: float = 0.0
    tools_used: List[str] = field(default_factory=list)
    scanned_by: str = "Innora-Sentinel"


class UnifiedReportGenerator:
    """
    Unified Report Generator class.
    Consolidates logic from multiple legacy report generators.
    """

    def __init__(self, output_dir: str = "reports") -> None:
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)
        self.findings: List[Vulnerability] = []
        self.metadata: Optional[ReportMetadata] = None

    def set_metadata(self, metadata: ReportMetadata) -> None:
        """Set report metadata."""
        self.metadata = metadata

    def add_finding(self, finding: Vulnerability) -> None:
        """Add a single finding to the report."""
        self.findings.append(finding)

    def add_findings(self, findings: List[Vulnerability]) -> None:
        """Add multiple findings."""
        self.findings.extend(findings)

    def generate(self, format: ReportFormat = ReportFormat.JSON, filename: str = "report") -> Any:
        """
        Generate the report in the specified format.
        """
        if not self.metadata:
            # Create default metadata if missing
            self.metadata = ReportMetadata(
                report_id=f"rep_{int(time.time())}", target_name="unknown_target"
            )

        output_path = os.path.join(self.output_dir, f"{filename}.{format.value}")

        try:
            if format == ReportFormat.JSON:
                self._generate_json(output_path)
            elif format == ReportFormat.SARIF:
                self._generate_sarif(output_path)
            elif format == ReportFormat.HTML:
                self._generate_html(output_path)
            elif format == ReportFormat.MARKDOWN:
                self._generate_markdown(output_path)
            # PDF requires additional libraries usually, can add later or use HTML->PDF
            else:
                logger.warning(f"Format {format.value} not yet implemented. Fallback to JSON.")
                self._generate_json(output_path + ".json")

            logger.info(f"Report generated: {output_path}")
            return output_path
        except Exception as e:
            logger.error(f"Failed to generate report: {e}")
            raise

    def _generate_json(self, path: str) -> None:
        """Generate JSON report."""
        report_data = {
            "metadata": asdict(self.metadata),
            "summary": self._generate_summary(),
            "findings": [asdict(f) for f in self.findings],
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)

    def _generate_sarif(self, path: str) -> None:
        """Generate SARIF format report (Industry Standard)."""
        rules = []
        results = []
        rule_map = {}

        for finding in self.findings:
            rule_id = finding.id
            if rule_id not in rule_map:
                rule_index = len(rules)
                rule_map[rule_id] = rule_index
                rules.append(
                    {
                        "id": rule_id,
                        "name": finding.title,
                        "shortDescription": {"text": finding.title},
                        "fullDescription": {"text": finding.description},
                        "properties": {
                            "severity": finding.severity,
                            "security-severity": (
                                str(finding.cvss_score) if finding.cvss_score else "0"
                            ),
                        },
                    }
                )

            results.append(
                {
                    "ruleId": rule_id,
                    "ruleIndex": rule_map[rule_id],
                    "level": self._map_severity_to_sarif(finding.severity),
                    "message": {"text": finding.description},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file_path or "unknown"},
                                "region": {"startLine": finding.line_number or 1},
                            }
                        }
                    ],
                }
            )

        sarif_data = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": self.metadata.scanned_by, "rules": rules}},
                    "results": results,
                }
            ],
        }

        with open(path, "w", encoding="utf-8") as f:
            json.dump(sarif_data, f, indent=2)

    def _generate_html(self, path: str) -> None:
        """Generate HTML report (Basic implementation)."""
        # In production, use Jinja2 templates. Here we generate a simple HTML string.
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Security Report - {self.metadata.target_name}</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                .header {{ background-color: #f8f9fa; padding: 20px; border-radius: 5px; }}
                .summary {{ display: flex; gap: 20px; margin-top: 20px; }}
                .card {{ border: 1px solid #ddd; padding: 15px; border-radius: 5px; flex: 1; }}
                .finding {{ border-left: 5px solid #ddd; margin: 15px 0; padding: 10px; background: #fff; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
                .severity-Critical {{ border-left-color: #d9534f; }}
                .severity-High {{ border-left-color: #f0ad4e; }}
                .severity-Medium {{ border-left-color: #f0ad4e; }}
                .severity-Low {{ border-left-color: #5bc0de; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>Security Analysis Report</h1>
                <p>Target: {self.metadata.target_name}</p>
                <p>Date: {self.metadata.scan_date}</p>
            </div>

            <div class="summary">
                <div class="card">
                    <h3>Summary</h3>
                    <p>Total Findings: {len(self.findings)}</p>
                </div>
            </div>

            <h2>Findings</h2>
            {"".join([self._format_finding_html(f) for f in self.findings])}
        </body>
        </html>
        """
        with open(path, "w", encoding="utf-8") as f:
            f.write(html_content)

    def _generate_markdown(self, path: str) -> None:
        """Generate Markdown report."""
        md_content = f"# Security Report: {self.metadata.target_name}\n\n"
        md_content += f"**Date:** {self.metadata.scan_date}\n"
        md_content += f"**Tool:** {self.metadata.scanned_by}\n\n"

        md_content += "## Summary\n"
        summary = self._generate_summary()
        for k, v in summary.items():
            md_content += f"- **{k}:** {v}\n"

        md_content += "\n## Findings\n"
        for finding in self.findings:
            md_content += f"### [{finding.severity}] {finding.title}\n"
            md_content += f"**Description:** {finding.description}\n\n"
            if finding.file_path:
                md_content += f"**Location:** `{finding.file_path}:{finding.line_number}`\n\n"
            if finding.remediation:
                md_content += f"**Remediation:** {finding.remediation}\n\n"
            md_content += "---\n"

        with open(path, "w", encoding="utf-8") as f:
            f.write(md_content)

    def _generate_summary(self) -> Dict[str, int]:
        """Generate summary stats."""
        summary = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in self.findings:
            if f.severity in summary:
                summary[f.severity] += 1
            else:
                summary["Info"] += 1  # Default bucket
        return summary

    def _map_severity_to_sarif(self, severity: str) -> str:
        """Map internal severity to SARIF levels."""
        severity = severity.lower()
        if severity in ["critical", "high"]:
            return "error"
        if severity == "medium":
            return "warning"
        return "note"

    def _format_finding_html(self, finding: Vulnerability) -> str:
        return f"""
        <div class="finding severity-{finding.severity}">
            <h3>{finding.title} <small>({finding.severity})</small></h3>
            <p>{finding.description}</p>
            <p><strong>Location:</strong> {finding.file_path}:{finding.line_number}</p>
            <p><strong>Remediation:</strong> {finding.remediation}</p>
        </div>
        """
