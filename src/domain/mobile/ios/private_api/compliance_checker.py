"""
App Store Compliance Checker

This module checks iOS applications for compliance with App Store guidelines,
focusing on private API usage and other potential violations.
"""

import json
import logging
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import requests
from bs4 import BeautifulSoup


@dataclass
class GuidelineViolation:
    """Represents a guideline violation"""

    guideline_number: str
    title: str
    description: str
    severity: str  # low, medium, high, critical
    evidence: List[str] = field(default_factory=list)
    recommendation: str = ""
    references: List[str] = field(default_factory=list)


@dataclass
class ComplianceResult:
    """Overall compliance check result"""

    is_compliant: bool
    compliance_score: float
    violations: List[GuidelineViolation]
    warnings: List[Dict[str, str]]
    passed_checks: List[str]
    scan_date: str
    app_info: Dict[str, Any]


class AppStoreComplianceChecker:
    """Checks app compliance with App Store guidelines"""

    def __init__(self, cache_dir: Optional[str] = None) -> None:
        self.logger = logging.getLogger(__name__)
        self.cache_dir = (
            Path(cache_dir) if cache_dir else Path.home() / ".innora_sentinel" / "compliance_cache"
        )
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # Initialize guidelines database
        self.guidelines_db = self._initialize_guidelines_db()
        self.violation_patterns = self._load_violation_patterns()
        self.exemptions = self._load_exemptions()

        # Update guidelines if needed
        self._update_guidelines_if_needed()

    def _initialize_guidelines_db(self) -> sqlite3.Connection:
        """Initialize SQLite database for guidelines"""
        db_path = self.cache_dir / "guidelines.db"
        conn = sqlite3.connect(str(db_path))

        # Create tables
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS guidelines (
                guideline_id TEXT PRIMARY KEY,
                section TEXT,
                title TEXT,
                description TEXT,
                last_updated TEXT,
                url TEXT
            )
        """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS violation_patterns (
                pattern_id INTEGER PRIMARY KEY AUTOINCREMENT,
                guideline_id TEXT,
                pattern_type TEXT,
                pattern_value TEXT,
                severity TEXT,
                description TEXT,
                FOREIGN KEY (guideline_id) REFERENCES guidelines(guideline_id)
            )
        """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS known_rejections (
                rejection_id INTEGER PRIMARY KEY AUTOINCREMENT,
                app_name TEXT,
                guideline_id TEXT,
                rejection_reason TEXT,
                rejection_date TEXT,
                resolved BOOLEAN,
                FOREIGN KEY (guideline_id) REFERENCES guidelines(guideline_id)
            )
        """
        )

        conn.commit()
        return conn

    def _load_violation_patterns(self) -> Dict[str, List[Dict[str, Any]]]:
        """Load violation patterns from database"""
        patterns = {}

        # Default patterns if database is empty
        default_patterns = {
            "2.5.1": [
                {
                    "type": "api_usage",
                    "pattern": r"LSApplicationWorkspace|MobileInstallation|SpringBoardServices",
                    "severity": "critical",
                    "description": "Private API usage",
                },
                {
                    "type": "string_pattern",
                    "pattern": r"/_[A-Z][a-zA-Z]+:|_.*Private.*|_.*Internal.*",
                    "severity": "high",
                    "description": "Private method naming pattern",
                },
            ],
            "2.5.2": [
                {
                    "type": "runtime_manipulation",
                    "pattern": r"method_exchangeImplementations|method_setImplementation",
                    "severity": "high",
                    "description": "Runtime manipulation",
                },
                {
                    "type": "dynamic_loading",
                    "pattern": r"dlopen.*PrivateFrameworks|dlsym",
                    "severity": "medium",
                    "description": "Dynamic loading of private frameworks",
                },
            ],
            "2.5.13": [
                {
                    "type": "system_info",
                    "pattern": r"sysctlbyname|sysctl|uname",
                    "severity": "medium",
                    "description": "System information access",
                }
            ],
            "4.2.2": [
                {
                    "type": "minimum_functionality",
                    "pattern": r"UIWebView|WKWebView.*loadRequest.*http",
                    "severity": "medium",
                    "description": "App wrapper detection",
                }
            ],
            "5.1.1": [
                {
                    "type": "data_collection",
                    "pattern": r"deviceUniqueIdentifier|uniqueIdentifier|IDFA",
                    "severity": "high",
                    "description": "Inappropriate data collection",
                }
            ],
        }

        # Load from database or use defaults
        cursor = self.guidelines_db.cursor()
        cursor.execute("SELECT COUNT(*) FROM violation_patterns")
        if cursor.fetchone()[0] == 0:
            # Insert default patterns
            for guideline_id, guideline_patterns in default_patterns.items():
                for pattern in guideline_patterns:
                    cursor.execute(
                        """
                        INSERT INTO violation_patterns
                        (guideline_id, pattern_type, pattern_value, severity, description)
                        VALUES (?, ?, ?, ?, ?)
                    """,
                        (
                            guideline_id,
                            pattern["type"],
                            pattern["pattern"],
                            pattern["severity"],
                            pattern["description"],
                        ),
                    )
            self.guidelines_db.commit()

        # Load patterns
        cursor.execute(
            """
            SELECT guideline_id, pattern_type, pattern_value, severity, description
            FROM violation_patterns
        """
        )

        for row in cursor.fetchall():
            guideline_id, pattern_type, pattern_value, severity, description = row
            if guideline_id not in patterns:
                patterns[guideline_id] = []

            patterns[guideline_id].append(
                {
                    "type": pattern_type,
                    "pattern": pattern_value,
                    "severity": severity,
                    "description": description,
                }
            )

        return patterns

    def _load_exemptions(self) -> Dict[str, List[str]]:
        """Load exemptions for certain violations"""
        return {
            "2.5.1": [
                # Some WebKit internals are technically private but allowed
                "_WebKit.*",
                "_Web.*",
            ],
            "4.2.2": [
                # Hybrid apps are allowed to use web views
                "React Native",
                "Ionic",
                "Cordova",
            ],
        }

    def _update_guidelines_if_needed(self) -> None:
        """Update guidelines from Apple if needed"""
        # Check last update
        cursor = self.guidelines_db.cursor()
        cursor.execute("SELECT MAX(last_updated) FROM guidelines")
        last_update = cursor.fetchone()[0]

        if last_update:
            last_update_date = datetime.fromisoformat(last_update)
            if datetime.now() - last_update_date < timedelta(days=7):
                return  # Updated recently

        # Update guidelines (in production, would scrape Apple's site)
        self._populate_default_guidelines()

    def _populate_default_guidelines(self) -> None:
        """Populate database with default guidelines"""
        guidelines = [
            (
                "2.5.1",
                "2.5",
                "Private APIs",
                "Apps should only use public APIs and must not use private APIs",
                "https://developer.apple.com/app-store/review/guidelines/#software-requirements",
            ),
            (
                "2.5.2",
                "2.5",
                "Runtime Modifications",
                "Apps must not download or install standalone apps, kexts, additional code, or resources to add functionality",
                "https://developer.apple.com/app-store/review/guidelines/#software-requirements",
            ),
            (
                "2.5.13",
                "2.5",
                "System Information",
                "Apps must not access system information in unauthorized ways",
                "https://developer.apple.com/app-store/review/guidelines/#software-requirements",
            ),
            (
                "4.2.2",
                "4.2",
                "Minimum Functionality",
                "Apps should include features, content, and UI beyond a repackaged website",
                "https://developer.apple.com/app-store/review/guidelines/#minimum-functionality",
            ),
            (
                "5.1.1",
                "5.1",
                "Data Collection and Storage",
                "Apps must not collect user data without permission",
                "https://developer.apple.com/app-store/review/guidelines/#privacy",
            ),
        ]

        cursor = self.guidelines_db.cursor()
        for guideline in guidelines:
            cursor.execute(
                """
                INSERT OR REPLACE INTO guidelines
                (guideline_id, section, title, description, last_updated, url)
                VALUES (?, ?, ?, ?, ?, ?)
            """,
                (*guideline, datetime.now().isoformat()),
            )

        self.guidelines_db.commit()

    def check_compliance(
        self, scan_results: Dict[str, Any], app_info: Optional[Dict[str, Any]] = None
    ) -> ComplianceResult:
        """
        Check app compliance with App Store guidelines

        Args:
            scan_results: Results from private API scan
            app_info: Optional app information

        Returns:
            ComplianceResult with violations and recommendations
        """
        self.logger.info("Starting compliance check")

        violations = []
        warnings = []
        passed_checks = []

        # Check each guideline
        for guideline_id, patterns in self.violation_patterns.items():
            guideline_violations = self._check_guideline(guideline_id, patterns, scan_results)

            if guideline_violations:
                violations.extend(guideline_violations)
            else:
                passed_checks.append(guideline_id)

        # Additional checks
        warnings.extend(self._check_warnings(scan_results))

        # Calculate compliance score
        total_checks = len(self.violation_patterns) + len(warnings)
        passed_count = len(passed_checks)
        compliance_score = (passed_count / total_checks * 100) if total_checks > 0 else 100

        # Adjust score based on violation severity
        for violation in violations:
            if violation.severity == "critical":
                compliance_score -= 20
            elif violation.severity == "high":
                compliance_score -= 10
            elif violation.severity == "medium":
                compliance_score -= 5

        compliance_score = max(0, compliance_score)

        return ComplianceResult(
            is_compliant=len(violations) == 0,
            compliance_score=compliance_score,
            violations=violations,
            warnings=warnings,
            passed_checks=passed_checks,
            scan_date=datetime.now().isoformat(),
            app_info=app_info or {},
        )

    def _check_guideline(
        self, guideline_id: str, patterns: List[Dict[str, Any]], scan_results: Dict[str, Any]
    ) -> List[GuidelineViolation]:
        """Check a specific guideline for violations"""
        violations = []

        for pattern in patterns:
            pattern_type = pattern["type"]
            pattern_value = pattern["pattern"]

            evidence = []

            if pattern_type == "api_usage":
                # Check private APIs
                for api in scan_results.get("private_apis", []):
                    api_name = api.get("api_name") or getattr(api, "api_name", "")
                    if re.search(pattern_value, api_name):
                        evidence.append(f"Private API: {api_name}")

            elif pattern_type == "string_pattern":
                # Check suspicious strings
                for suspicious in scan_results.get("suspicious_patterns", []):
                    if suspicious.get("type") == "suspicious_string":
                        value = suspicious.get("value", "")
                        if re.search(pattern_value, value):
                            evidence.append(f"Suspicious pattern: {value}")

            elif pattern_type == "runtime_manipulation":
                # Check runtime manipulation
                for suspicious in scan_results.get("suspicious_patterns", []):
                    if suspicious.get("type") == "runtime_manipulation":
                        value = suspicious.get("value", "")
                        if re.search(pattern_value, value):
                            evidence.append(f"Runtime manipulation: {value}")

            elif pattern_type == "dynamic_loading":
                # Check dynamic loading
                for suspicious in scan_results.get("suspicious_patterns", []):
                    if suspicious.get("type") == "dynamic_loading":
                        value = suspicious.get("value", "")
                        if re.search(pattern_value, value):
                            evidence.append(f"Dynamic loading: {value}")

            # Check for exemptions
            if evidence and guideline_id in self.exemptions:
                evidence = [
                    e
                    for e in evidence
                    if not any(
                        re.search(exemption, e) for exemption in self.exemptions[guideline_id]
                    )
                ]

            if evidence:
                # Get guideline info
                cursor = self.guidelines_db.cursor()
                cursor.execute(
                    "SELECT title, description, url FROM guidelines WHERE guideline_id = ?",
                    (guideline_id,),
                )
                row = cursor.fetchone()

                if row:
                    title, description, url = row

                    violation = GuidelineViolation(
                        guideline_number=guideline_id,
                        title=title,
                        description=description,
                        severity=pattern["severity"],
                        evidence=evidence,
                        recommendation=self._get_recommendation(guideline_id, pattern_type),
                        references=[url] if url else [],
                    )

                    violations.append(violation)

        return violations

    def _check_warnings(self, scan_results: Dict[str, Any]) -> List[Dict[str, str]]:
        """Check for potential issues that may not be direct violations"""
        warnings = []

        # Check for deprecated APIs
        deprecated_apis = [
            "UIWebView",
            "ABAddressBook",
            "ALAssetsLibrary",
            "AudioSessionServices",
            "MPMoviePlayerController",
        ]

        for api in scan_results.get("apis", []):
            api_name = api.get("api_name", "")
            if any(deprecated in api_name for deprecated in deprecated_apis):
                warnings.append(
                    {
                        "type": "deprecated_api",
                        "message": f"Deprecated API usage: {api_name}",
                        "severity": "medium",
                        "recommendation": "Update to use modern replacement APIs",
                    }
                )

        # Check for potential security issues
        security_patterns = [
            ("eval", "Code evaluation detected - potential security risk"),
            ("http://", "Insecure HTTP usage - use HTTPS"),
            ("NSAllowsArbitraryLoads", "ATS exceptions - review security implications"),
        ]

        for pattern, message in security_patterns:
            for suspicious in scan_results.get("suspicious_patterns", []):
                if pattern in suspicious.get("value", ""):
                    warnings.append(
                        {
                            "type": "security_warning",
                            "message": message,
                            "severity": "high",
                            "recommendation": "Review and fix security issues",
                        }
                    )

        return warnings

    def _get_recommendation(self, guideline_id: str, pattern_type: str) -> str:
        """Get recommendation for a specific violation"""
        recommendations = {
            "2.5.1": {
                "api_usage": "Remove all private API usage and use only public APIs",
                "string_pattern": "Review method naming and remove private method references",
            },
            "2.5.2": {
                "runtime_manipulation": "Remove runtime manipulation code and use standard APIs",
                "dynamic_loading": "Link frameworks statically instead of dynamic loading",
            },
            "2.5.13": {"system_info": "Use only approved methods for accessing device information"},
            "4.2.2": {"minimum_functionality": "Add native functionality beyond web content"},
            "5.1.1": {"data_collection": "Request proper permissions for data collection"},
        }

        return recommendations.get(guideline_id, {}).get(
            pattern_type, "Review and fix the violation according to App Store guidelines"
        )

    def record_rejection(
        self, app_name: str, guideline_id: str, reason: str, resolved: bool = False
    ):
        """Record a known App Store rejection"""
        cursor = self.guidelines_db.cursor()
        cursor.execute(
            """
            INSERT INTO known_rejections
            (app_name, guideline_id, rejection_reason, rejection_date, resolved)
            VALUES (?, ?, ?, ?, ?)
        """,
            (app_name, guideline_id, reason, datetime.now().isoformat(), resolved),
        )
        self.guidelines_db.commit()

    def get_rejection_history(self, guideline_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get known rejection history"""
        cursor = self.guidelines_db.cursor()

        if guideline_id:
            cursor.execute(
                """
                SELECT app_name, guideline_id, rejection_reason, rejection_date, resolved
                FROM known_rejections
                WHERE guideline_id = ?
                ORDER BY rejection_date DESC
            """,
                (guideline_id,),
            )
        else:
            cursor.execute(
                """
                SELECT app_name, guideline_id, rejection_reason, rejection_date, resolved
                FROM known_rejections
                ORDER BY rejection_date DESC
            """
            )

        rejections = []
        for row in cursor.fetchall():
            app_name, guideline_id, reason, date, resolved = row
            rejections.append(
                {
                    "app_name": app_name,
                    "guideline_id": guideline_id,
                    "reason": reason,
                    "date": date,
                    "resolved": bool(resolved),
                }
            )

        return rejections

    def generate_compliance_report(self, result: ComplianceResult, format: str = "text") -> str:
        """Generate compliance report"""
        if format == "json":
            return json.dumps(result.__dict__, indent=2, default=str)

        if format == "text":
            lines = []
            lines.append("App Store Compliance Report")
            lines.append("=" * 30)
            lines.append(f"\nScan Date: {result.scan_date}")
            lines.append(f"Compliance Score: {result.compliance_score:.1f}%")
            lines.append(f"Status: {'COMPLIANT' if result.is_compliant else 'NON-COMPLIANT'}")

            if result.violations:
                lines.append("\nViolations Found:")
                lines.append("-" * 20)

                for violation in result.violations:
                    lines.append(f"\nGuideline {violation.guideline_number}: {violation.title}")
                    lines.append(f"Severity: {violation.severity.upper()}")
                    lines.append(f"Description: {violation.description}")

                    if violation.evidence:
                        lines.append("Evidence:")
                        for evidence in violation.evidence:
                            lines.append(f"  - {evidence}")

                    lines.append(f"Recommendation: {violation.recommendation}")

            if result.warnings:
                lines.append("\nWarnings:")
                lines.append("-" * 20)

                for warning in result.warnings:
                    lines.append(f"\n{warning['type']}: {warning['message']}")
                    lines.append(f"Severity: {warning['severity']}")
                    lines.append(f"Recommendation: {warning['recommendation']}")

            if result.passed_checks:
                lines.append("\nPassed Checks:")
                lines.append("-" * 20)
                for check in result.passed_checks:
                    lines.append(f"  ✓ Guideline {check}")

            lines.append("\nNext Steps:")
            if result.is_compliant:
                lines.append("  - App appears compliant with App Store guidelines")
                lines.append("  - Proceed with App Store submission")
            else:
                lines.append("  - Address all violations before submission")
                lines.append("  - Review warnings for potential issues")
                lines.append("  - Re-run compliance check after fixes")

            return "\n".join(lines)

        if format == "html":
            html = f"""
            <html>
            <head>
                <title>App Store Compliance Report</title>
                <style>
                    body {{ font-family: Arial, sans-serif; margin: 20px; }}
                    .compliant {{ color: green; }}
                    .non-compliant {{ color: red; }}
                    .critical {{ background-color: #f8d7da; }}
                    .high {{ background-color: #fff3cd; }}
                    .medium {{ background-color: #cce5ff; }}
                    .low {{ background-color: #d4edda; }}
                    .violation {{ margin: 10px 0; padding: 10px; border-radius: 5px; }}
                </style>
            </head>
            <body>
                <h1>App Store Compliance Report</h1>
                <p>Scan Date: {result.scan_date}</p>
                <p>Compliance Score: {result.compliance_score:.1f}%</p>
                <p>Status: <span class="{"compliant" if result.is_compliant else "non-compliant"}">
                    {"COMPLIANT" if result.is_compliant else "NON-COMPLIANT"}</span></p>
            """

            if result.violations:
                html += "<h2>Violations</h2>"
                for violation in result.violations:
                    html += f"""
                    <div class="violation {violation.severity}">
                        <h3>Guideline {violation.guideline_number}: {violation.title}</h3>
                        <p>Severity: {violation.severity.upper()}</p>
                        <p>{violation.description}</p>
                        <p><strong>Recommendation:</strong> {violation.recommendation}</p>
                    </div>
                    """

            html += "</body></html>"
            return html

        raise ValueError(f"Unsupported format: {format}")

    def update_guideline(self, guideline_id: str, patterns: List[Dict[str, Any]]) -> None:
        """Update violation patterns for a guideline"""
        cursor = self.guidelines_db.cursor()

        # Remove existing patterns
        cursor.execute("DELETE FROM violation_patterns WHERE guideline_id = ?", (guideline_id,))

        # Insert new patterns
        for pattern in patterns:
            cursor.execute(
                """
                INSERT INTO violation_patterns
                (guideline_id, pattern_type, pattern_value, severity, description)
                VALUES (?, ?, ?, ?, ?)
            """,
                (
                    guideline_id,
                    pattern["type"],
                    pattern["pattern"],
                    pattern["severity"],
                    pattern["description"],
                ),
            )

        self.guidelines_db.commit()

        # Reload patterns
        self.violation_patterns = self._load_violation_patterns()


def main() -> None:
    """Main function for testing"""
    # Sample scan results
    scan_results = {
        "private_apis": [
            {"api_name": "LSApplicationWorkspace", "framework": "MobileCoreServices"},
            {"api_name": "_internalMethod", "framework": "UIKit"},
        ],
        "suspicious_patterns": [
            {"type": "runtime_manipulation", "value": "method_exchangeImplementations"},
            {"type": "suspicious_string", "value": "_privateMethod"},
        ],
    }

    # Create checker
    checker = AppStoreComplianceChecker()

    # Check compliance
    result = checker.check_compliance(scan_results)

    # Generate report
    print(checker.generate_compliance_report(result))

    # Record a sample rejection
    checker.record_rejection("SampleApp", "2.5.1", "App uses private API LSApplicationWorkspace")

    # Get rejection history
    history = checker.get_rejection_history("2.5.1")
    print("\nRejection History for 2.5.1:")
    for rejection in history:
        print(f"  - {rejection['app_name']}: {rejection['reason']}")


if __name__ == "__main__":
    main()
