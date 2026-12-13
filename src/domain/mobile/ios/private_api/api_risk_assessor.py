"""
Private API Risk Assessor

This module provides comprehensive risk assessment for private API usage
in iOS applications, generating detailed reports and recommendations.
"""

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import seaborn as sns

from src.domain.types import RiskLevel


@dataclass
class RiskFactor:
    """Represents a single risk factor"""

    category: str
    description: str
    severity: str  # low, medium, high, critical
    impact: str
    likelihood: str  # rare, unlikely, possible, likely, certain
    score: float
    evidence: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


class APIRiskAssessor:
    """Assesses risk of private API usage"""

    def __init__(self) -> None:
        self.logger = logging.getLogger(__name__)
        self.risk_matrix = self._initialize_risk_matrix()
        self.api_risk_database = self._load_api_risk_database()
        self.compliance_rules = self._load_compliance_rules()

    def _initialize_risk_matrix(self) -> Dict[str, Dict[str, float]]:
        """Initialize risk scoring matrix"""
        return {
            "likelihood": {
                "rare": 0.1,
                "unlikely": 0.3,
                "possible": 0.5,
                "likely": 0.7,
                "certain": 0.9,
            },
            "impact": {"minimal": 0.2, "minor": 0.4, "moderate": 0.6, "major": 0.8, "severe": 1.0},
            "severity_multiplier": {"low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0},
        }

    def _load_api_risk_database(self) -> Dict[str, Dict[str, Any]]:
        """Load database of known API risks"""
        return {
            "LSApplicationWorkspace": {
                "risk_level": "high",
                "rejection_probability": 0.9,
                "categories": ["privacy", "security"],
                "description": "Access to installed applications list",
                "alternatives": ["NSBundle APIs", "URL schemes"],
                "known_rejections": True,
            },
            "MobileInstallation": {
                "risk_level": "critical",
                "rejection_probability": 0.95,
                "categories": ["security", "system"],
                "description": "App installation/uninstallation capabilities",
                "alternatives": ["App Store APIs only"],
                "known_rejections": True,
            },
            "SpringBoardServices": {
                "risk_level": "critical",
                "rejection_probability": 0.95,
                "categories": ["system", "ui"],
                "description": "SpringBoard interaction",
                "alternatives": ["Public UIApplication APIs"],
                "known_rejections": True,
            },
            "IOSurface": {
                "risk_level": "medium",
                "rejection_probability": 0.6,
                "categories": ["graphics", "performance"],
                "description": "Low-level graphics surface access",
                "alternatives": ["CALayer", "Core Image"],
                "known_rejections": False,
            },
            "CPDistributedMessagingCenter": {
                "risk_level": "high",
                "rejection_probability": 0.85,
                "categories": ["ipc", "security"],
                "description": "Inter-process communication",
                "alternatives": ["XPC Services", "App Groups"],
                "known_rejections": True,
            },
        }

    def _load_compliance_rules(self) -> Dict[str, Any]:
        """Load App Store compliance rules"""
        return {
            "app_store_guidelines": {
                "2.5.1": {
                    "title": "Private API Usage",
                    "description": "Apps may not use private APIs",
                    "violations": ["private_api_usage", "undocumented_features"],
                },
                "2.5.2": {
                    "title": "System Modification",
                    "description": "Apps may not modify system behavior",
                    "violations": ["runtime_manipulation", "method_swizzling"],
                },
                "5.2.1": {
                    "title": "Intellectual Property",
                    "description": "Apps must respect Apple's intellectual property",
                    "violations": ["reverse_engineering", "framework_modification"],
                },
            },
            "security_requirements": {
                "data_protection": {
                    "description": "Apps must protect user data",
                    "violations": ["keychain_bypass", "privacy_violation"],
                },
                "sandbox_compliance": {
                    "description": "Apps must respect sandbox restrictions",
                    "violations": ["sandbox_escape", "restricted_file_access"],
                },
            },
        }

    def assess_risk(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """
        Perform comprehensive risk assessment

        Args:
            scan_results: Results from private API scan

        Returns:
            Complete risk assessment report
        """
        self.logger.info("Starting risk assessment")

        risk_factors = []

        # Assess private API usage
        api_factors = self._assess_api_usage(scan_results.get("private_apis", []))
        risk_factors.extend(api_factors)

        # Assess patterns and behaviors
        pattern_factors = self._assess_patterns(scan_results.get("suspicious_patterns", []))
        risk_factors.extend(pattern_factors)

        # Assess compliance violations
        compliance_factors = self._assess_compliance(scan_results)
        risk_factors.extend(compliance_factors)

        # Calculate overall risk
        overall_risk = self._calculate_overall_risk(risk_factors)

        # Generate recommendations
        recommendations = self._generate_recommendations(risk_factors, scan_results)

        # Estimate rejection probability
        rejection_probability = self._estimate_rejection_probability(risk_factors)

        # Create assessment report
        report = {
            "assessment_date": datetime.now().isoformat(),
            "overall_risk": overall_risk,
            "rejection_probability": rejection_probability,
            "risk_factors": [self._serialize_risk_factor(f) for f in risk_factors],
            "categories": self._categorize_risks(risk_factors),
            "recommendations": recommendations,
            "compliance_summary": self._generate_compliance_summary(compliance_factors),
            "executive_summary": self._generate_executive_summary(
                overall_risk, rejection_probability, risk_factors
            ),
        }

        return report

    def _assess_api_usage(self, private_apis: List[Any]) -> List[RiskFactor]:
        """Assess risk from private API usage"""
        risk_factors = []

        # Group APIs by framework
        framework_usage = defaultdict(list)
        for api in private_apis:
            framework = api.get("framework") or api.framework
            framework_usage[framework].append(api)

        # Assess each framework
        for framework, apis in framework_usage.items():
            # Check if framework is in risk database
            framework_risk = self.api_risk_database.get(framework, {})

            if framework in self.api_risk_database.get("SpringBoardServices", {}).get(
                "framework", ""
            ):
                severity = "critical"
                impact = "severe"
            elif framework_risk.get("risk_level") == "high":
                severity = "high"
                impact = "major"
            else:
                severity = "medium"
                impact = "moderate"

            risk_factor = RiskFactor(
                category="private_api_usage",
                description=f"Use of private {framework} APIs",
                severity=severity,
                impact=impact,
                likelihood="certain",  # We detected it, so it's certain
                score=self._calculate_risk_score(severity, impact, "certain"),
                evidence=[
                    api.get("api_name") or getattr(api, "api_name", str(api)) for api in apis[:5]
                ],
                recommendations=framework_risk.get("alternatives", []),
            )

            risk_factors.append(risk_factor)

        # Assess specific high-risk APIs
        for api in private_apis:
            api_name = api.get("api_name") or getattr(api, "api_name", "")

            if api_name in self.api_risk_database:
                api_risk = self.api_risk_database[api_name]

                risk_factor = RiskFactor(
                    category="high_risk_api",
                    description=f"Use of {api_name}: {api_risk['description']}",
                    severity=api_risk["risk_level"],
                    impact="severe" if api_risk["risk_level"] == "critical" else "major",
                    likelihood="certain",
                    score=self._calculate_risk_score(
                        api_risk["risk_level"],
                        "severe" if api_risk["risk_level"] == "critical" else "major",
                        "certain",
                    ),
                    evidence=[api_name],
                    recommendations=api_risk.get("alternatives", []),
                )

                risk_factors.append(risk_factor)

        return risk_factors

    def _assess_patterns(self, patterns: List[Dict[str, Any]]) -> List[RiskFactor]:
        """Assess risk from suspicious patterns"""
        risk_factors = []

        # Group patterns by type
        pattern_groups = defaultdict(list)
        for pattern in patterns:
            pattern_groups[pattern.get("type", "unknown")].append(pattern)

        # Assess each pattern type
        pattern_risks = {
            "runtime_manipulation": ("high", "major", "Method swizzling or runtime manipulation"),
            "dynamic_loading": ("medium", "moderate", "Dynamic library loading"),
            "suspicious_string": ("low", "minor", "Suspicious string patterns"),
            "restricted_file_access": ("high", "major", "Access to restricted file paths"),
            "suspicious_url_scheme": ("medium", "moderate", "Suspicious URL schemes"),
        }

        for pattern_type, patterns_list in pattern_groups.items():
            if pattern_type in pattern_risks:
                severity, impact, description = pattern_risks[pattern_type]

                risk_factor = RiskFactor(
                    category="suspicious_pattern",
                    description=description,
                    severity=severity,
                    impact=impact,
                    likelihood="likely" if len(patterns_list) > 5 else "possible",
                    score=self._calculate_risk_score(
                        severity, impact, "likely" if len(patterns_list) > 5 else "possible"
                    ),
                    evidence=[p.get("value", str(p)) for p in patterns_list[:3]],
                    recommendations=self._get_pattern_recommendations(pattern_type),
                )

                risk_factors.append(risk_factor)

        return risk_factors

    def _assess_compliance(self, scan_results: Dict[str, Any]) -> List[RiskFactor]:
        """Assess compliance violations"""
        risk_factors = []

        # Check each compliance rule
        for guideline_id, guideline in self.compliance_rules["app_store_guidelines"].items():
            violations = []

            # Check for violations
            for violation_type in guideline["violations"]:
                if violation_type == "private_api_usage" and scan_results.get("private_apis"):
                    violations.append("Detected private API usage")
                elif violation_type == "runtime_manipulation":
                    # Check patterns for runtime manipulation
                    for pattern in scan_results.get("suspicious_patterns", []):
                        if pattern.get("type") == "runtime_manipulation":
                            violations.append("Detected runtime manipulation")
                            break

            if violations:
                risk_factor = RiskFactor(
                    category="compliance_violation",
                    description=f"Violation of App Store Guideline {guideline_id}: {guideline['title']}",
                    severity="high",
                    impact="severe",  # App Store rejection is severe
                    likelihood="certain",
                    score=self._calculate_risk_score("high", "severe", "certain"),
                    evidence=violations,
                    recommendations=[
                        f"Review and comply with App Store Guideline {guideline_id}",
                        "Remove all private API usage",
                        "Use only documented public APIs",
                    ],
                )

                risk_factors.append(risk_factor)

        return risk_factors

    def _calculate_risk_score(self, severity: str, impact: str, likelihood: str) -> float:
        """Calculate risk score based on severity, impact, and likelihood"""
        impact_score = self.risk_matrix["impact"].get(impact, 0.5)
        likelihood_score = self.risk_matrix["likelihood"].get(likelihood, 0.5)
        severity_multiplier = self.risk_matrix["severity_multiplier"].get(severity, 1.0)

        # Risk = (Impact × Likelihood) × Severity Multiplier
        return (impact_score * likelihood_score) * severity_multiplier

    def _calculate_overall_risk(self, risk_factors: List[RiskFactor]) -> Dict[str, Any]:
        """Calculate overall risk level"""
        if not risk_factors:
            return {
                "level": RiskLevel.LOW.value,
                "score": 0,
                "description": "No significant risks detected",
            }

        # Calculate weighted average score
        total_score = sum(factor.score for factor in risk_factors)
        max_score = max(factor.score for factor in risk_factors)
        avg_score = total_score / len(risk_factors)

        # Count critical and high risks
        critical_count = sum(1 for f in risk_factors if f.severity == "critical")
        high_count = sum(1 for f in risk_factors if f.severity == "high")

        # Determine overall risk level
        if critical_count > 0 or max_score > 3.0:
            level = RiskLevel.CRITICAL
            description = "Critical risks detected - High probability of App Store rejection"
        elif high_count > 2 or max_score > 2.0:
            level = RiskLevel.HIGH
            description = "High risks detected - Significant probability of App Store rejection"
        elif avg_score > 1.0:
            level = RiskLevel.MEDIUM
            description = "Medium risks detected - Possible App Store rejection"
        else:
            level = RiskLevel.LOW
            description = "Low risks detected - Unlikely to face App Store rejection"

        return {
            "level": level.value,
            "score": max_score,
            "average_score": avg_score,
            "description": description,
            "critical_count": critical_count,
            "high_count": high_count,
        }

    def _estimate_rejection_probability(self, risk_factors: List[RiskFactor]) -> float:
        """Estimate probability of App Store rejection"""
        if not risk_factors:
            return 0.0

        # Base probability from risk factors
        max_probability = 0.0

        for factor in risk_factors:
            # Check if it's a known high-risk API
            if factor.category == "high_risk_api":
                for api_name in factor.evidence:
                    if api_name in self.api_risk_database:
                        api_prob = self.api_risk_database[api_name].get(
                            "rejection_probability", 0.5
                        )
                        max_probability = max(max_probability, api_prob)

            # Compliance violations have high rejection probability
            elif factor.category == "compliance_violation":
                max_probability = max(max_probability, 0.9)

            # Other factors contribute based on severity
            else:
                severity_probabilities = {"critical": 0.8, "high": 0.6, "medium": 0.3, "low": 0.1}
                factor_prob = severity_probabilities.get(factor.severity, 0.2)
                max_probability = max(max_probability, factor_prob)

        # Adjust based on number of factors
        num_factors = len(risk_factors)
        if num_factors > 5:
            max_probability = min(max_probability * 1.2, 1.0)

        return max_probability

    def _generate_recommendations(
        self, risk_factors: List[RiskFactor], scan_results: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Generate actionable recommendations"""
        recommendations = []
        added_recommendations = set()

        # Priority levels
        priority_map = {"critical": 1, "high": 2, "medium": 3, "low": 4}

        # Collect recommendations from risk factors
        for factor in risk_factors:
            for rec in factor.recommendations:
                if rec not in added_recommendations:
                    recommendations.append(
                        {
                            "recommendation": rec,
                            "priority": priority_map.get(factor.severity, 3),
                            "category": factor.category,
                            "impact": f"Addresses {factor.severity} risk: {factor.description}",
                        }
                    )
                    added_recommendations.add(rec)

        # Add general recommendations
        if any(f.category == "private_api_usage" for f in risk_factors):
            general_rec = (
                "Conduct thorough code review to identify and remove all private API usage"
            )
            if general_rec not in added_recommendations:
                recommendations.append(
                    {
                        "recommendation": general_rec,
                        "priority": 1,
                        "category": "general",
                        "impact": "Ensures compliance with App Store guidelines",
                    }
                )

        # Sort by priority
        recommendations.sort(key=lambda x: x["priority"])

        return recommendations

    def _categorize_risks(self, risk_factors: List[RiskFactor]) -> Dict[str, List[Dict[str, Any]]]:
        """Categorize risks by type"""
        categories = defaultdict(list)

        for factor in risk_factors:
            categories[factor.category].append(
                {
                    "description": factor.description,
                    "severity": factor.severity,
                    "score": factor.score,
                }
            )

        return dict(categories)

    def _generate_compliance_summary(self, compliance_factors: List[RiskFactor]) -> Dict[str, Any]:
        """Generate compliance summary"""
        violated_guidelines = []
        compliance_score = 100.0

        for factor in compliance_factors:
            if "Guideline" in factor.description:
                # Extract guideline number
                import re

                match = re.search(r"Guideline (\d+\.\d+\.\d+)", factor.description)
                if match:
                    guideline = match.group(1)
                    violated_guidelines.append(guideline)
                    compliance_score -= 20  # Each violation reduces score

        compliance_score = max(compliance_score, 0)

        return {
            "compliance_score": compliance_score,
            "violated_guidelines": violated_guidelines,
            "status": "compliant" if compliance_score == 100 else "non-compliant",
            "recommendation": (
                "Address all guideline violations before submission"
                if violated_guidelines
                else "No violations detected"
            ),
        }

    def _generate_executive_summary(
        self,
        overall_risk: Dict[str, Any],
        rejection_probability: float,
        risk_factors: List[RiskFactor],
    ) -> str:
        """Generate executive summary"""
        summary_parts = []

        # Overall assessment
        summary_parts.append(
            f"Risk Assessment: {overall_risk['level'].upper()} "
            f"(Score: {overall_risk['score']:.1f}/4.0)"
        )

        # Rejection probability
        summary_parts.append(f"App Store Rejection Probability: {rejection_probability * 100:.0f}%")

        # Key findings
        if overall_risk["critical_count"] > 0:
            summary_parts.append(
                f"Critical Issues: {overall_risk['critical_count']} critical risk factors identified"
            )

        if overall_risk["high_count"] > 0:
            summary_parts.append(
                f"High Risk Issues: {overall_risk['high_count']} high risk factors identified"
            )

        # Main concern
        if risk_factors:
            highest_risk = max(risk_factors, key=lambda x: x.score)
            summary_parts.append(f"Primary Concern: {highest_risk.description}")

        # Recommendation
        if overall_risk["level"] in ["critical", "high"]:
            summary_parts.append(
                "Recommendation: Do not submit to App Store until all critical and high risks are addressed"
            )
        elif overall_risk["level"] == "medium":
            summary_parts.append(
                "Recommendation: Address medium risks before App Store submission to improve acceptance chances"
            )
        else:
            summary_parts.append("Recommendation: Low risk profile - safe for App Store submission")

        return " | ".join(summary_parts)

    def _serialize_risk_factor(self, factor: RiskFactor) -> Dict[str, Any]:
        """Serialize RiskFactor to dictionary"""
        return {
            "category": factor.category,
            "description": factor.description,
            "severity": factor.severity,
            "impact": factor.impact,
            "likelihood": factor.likelihood,
            "score": factor.score,
            "evidence": factor.evidence,
            "recommendations": factor.recommendations,
        }

    def _get_pattern_recommendations(self, pattern_type: str) -> List[str]:
        """Get recommendations for specific pattern types"""
        recommendations = {
            "runtime_manipulation": [
                "Remove all runtime manipulation code",
                "Use standard Objective-C method calls",
                "Avoid method swizzling and dynamic method replacement",
            ],
            "dynamic_loading": [
                "Remove dynamic library loading",
                "Link frameworks statically",
                "Use only Apple-provided frameworks",
            ],
            "suspicious_string": [
                "Review and remove suspicious string patterns",
                "Ensure no references to jailbreak or private APIs",
            ],
            "restricted_file_access": [
                "Remove access to restricted file paths",
                "Use only app sandbox for file operations",
                "Use proper APIs for shared data access",
            ],
            "suspicious_url_scheme": [
                "Review URL scheme usage",
                "Remove any non-standard URL schemes",
                "Document legitimate URL scheme usage",
            ],
        }

        return recommendations.get(pattern_type, ["Review and address suspicious patterns"])

    def generate_report(self, assessment: Dict[str, Any], format: str = "json") -> str:
        """Generate assessment report in various formats"""
        if format == "json":
            return json.dumps(assessment, indent=2, default=str)

        if format == "markdown":
            md_lines = []

            # Header
            md_lines.append("# iOS Private API Risk Assessment Report")
            md_lines.append(f"\n**Date**: {assessment['assessment_date']}")
            md_lines.append("\n## Executive Summary")
            md_lines.append(assessment["executive_summary"])

            # Overall Risk
            md_lines.append("\n## Overall Risk Assessment")
            overall = assessment["overall_risk"]
            md_lines.append(f"- **Risk Level**: {overall['level'].upper()}")
            md_lines.append(f"- **Risk Score**: {overall['score']:.1f}/4.0")
            md_lines.append(
                f"- **Rejection Probability**: {assessment['rejection_probability'] * 100:.0f}%"
            )

            # Risk Factors
            md_lines.append("\n## Risk Factors")
            for factor in assessment["risk_factors"]:
                md_lines.append(f"\n### {factor['description']}")
                md_lines.append(f"- **Severity**: {factor['severity']}")
                md_lines.append(f"- **Impact**: {factor['impact']}")
                md_lines.append(f"- **Score**: {factor['score']:.2f}")

                if factor["evidence"]:
                    md_lines.append("- **Evidence**:")
                    for evidence in factor["evidence"]:
                        md_lines.append(f"  - {evidence}")

            # Recommendations
            md_lines.append("\n## Recommendations")
            for i, rec in enumerate(assessment["recommendations"], 1):
                md_lines.append(f"\n{i}. **{rec['recommendation']}**")
                md_lines.append(f"   - Priority: {rec['priority']}")
                md_lines.append(f"   - Impact: {rec['impact']}")

            # Compliance
            md_lines.append("\n## Compliance Summary")
            compliance = assessment["compliance_summary"]
            md_lines.append(f"- **Status**: {compliance['status'].upper()}")
            md_lines.append(f"- **Score**: {compliance['compliance_score']:.0f}%")

            if compliance["violated_guidelines"]:
                md_lines.append("- **Violated Guidelines**:")
                for guideline in compliance["violated_guidelines"]:
                    md_lines.append(f"  - {guideline}")

            return "\n".join(md_lines)

        if format == "html":
            # Convert markdown to HTML (lazy import: optional dep, keeps module
            # import/test-collection working when `markdown` is absent)
            import markdown

            md_content = self.generate_report(assessment, format="markdown")
            html_content = markdown.markdown(md_content, extensions=["tables", "fenced_code"])

            # Wrap in HTML template
            html_template = f"""
            <!DOCTYPE html>
            <html>
            <head>
                <title>iOS Private API Risk Assessment</title>
                <style>
                    body {{ font-family: Arial, sans-serif; margin: 40px; }}
                    h1, h2, h3 {{ color: #333; }}
                    .critical {{ color: #d9534f; }}
                    .high {{ color: #f0ad4e; }}
                    .medium {{ color: #5bc0de; }}
                    .low {{ color: #5cb85c; }}
                </style>
            </head>
            <body>
                {html_content}
            </body>
            </html>
            """

            return html_template

        raise ValueError(f"Unsupported format: {format}")

    def visualize_risk_distribution(self, assessment: Dict[str, Any], output_path: str) -> None:
        """Create visualization of risk distribution

        matplotlib is imported here, not at module level: this module is pulled in by the
        LangGraph tool registry, and importing pyplot there cost ~17s of cold start for a
        chart that most scans never draw.
        """
        import matplotlib.pyplot as plt

        # Set up the plot style
        plt.style.use("seaborn-v0_8")
        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=(12, 10))

        # 1. Risk Factor Distribution
        severities = [f["severity"] for f in assessment["risk_factors"]]
        severity_counts = {
            "critical": severities.count("critical"),
            "high": severities.count("high"),
            "medium": severities.count("medium"),
            "low": severities.count("low"),
        }

        colors = ["#d9534f", "#f0ad4e", "#5bc0de", "#5cb85c"]
        ax1.bar(severity_counts.keys(), severity_counts.values(), color=colors)
        ax1.set_title("Risk Factor Distribution by Severity")
        ax1.set_ylabel("Count")

        # 2. Risk Score Distribution
        scores = [f["score"] for f in assessment["risk_factors"]]
        ax2.hist(scores, bins=10, color="steelblue", edgecolor="black")
        ax2.set_title("Risk Score Distribution")
        ax2.set_xlabel("Risk Score")
        ax2.set_ylabel("Frequency")

        # 3. Category Distribution (Pie Chart)
        categories = assessment["categories"]
        category_counts = {cat: len(factors) for cat, factors in categories.items()}

        ax3.pie(category_counts.values(), labels=category_counts.keys(), autopct="%1.1f%%")
        ax3.set_title("Risk Factors by Category")

        # 4. Risk Matrix Heatmap
        risk_matrix = np.zeros((5, 5))
        impact_levels = ["minimal", "minor", "moderate", "major", "severe"]
        likelihood_levels = ["rare", "unlikely", "possible", "likely", "certain"]

        for factor in assessment["risk_factors"]:
            impact_idx = (
                impact_levels.index(factor["impact"]) if factor["impact"] in impact_levels else 2
            )
            likelihood_idx = (
                likelihood_levels.index(factor["likelihood"])
                if factor["likelihood"] in likelihood_levels
                else 2
            )
            risk_matrix[impact_idx][likelihood_idx] += 1

        sns.heatmap(
            risk_matrix,
            annot=True,
            fmt="g",
            cmap="YlOrRd",
            xticklabels=likelihood_levels,
            yticklabels=impact_levels,
            ax=ax4,
            cbar_kws={"label": "Number of Risks"},
        )
        ax4.set_title("Risk Matrix Heatmap")
        ax4.set_xlabel("Likelihood")
        ax4.set_ylabel("Impact")

        plt.tight_layout()
        plt.savefig(output_path, dpi=300, bbox_inches="tight")
        plt.close()

        self.logger.info(f"Risk visualization saved to {output_path}")


def main() -> None:
    """Main function for testing"""
    # Sample scan results
    scan_results = {
        "private_apis": [
            {
                "api_name": "LSApplicationWorkspace",
                "framework": "MobileCoreServices",
                "confidence": 0.95,
            },
            {"api_name": "_internalMethod", "framework": "UIKit", "confidence": 0.7},
        ],
        "suspicious_patterns": [
            {"type": "runtime_manipulation", "value": "method_exchangeImplementations"},
            {"type": "suspicious_string", "value": "/private/var/mobile"},
        ],
    }

    # Create assessor
    assessor = APIRiskAssessor()

    # Perform assessment
    assessment = assessor.assess_risk(scan_results)

    # Generate reports
    print(assessor.generate_report(assessment, format="markdown"))

    # Save visualization
    assessor.visualize_risk_distribution(assessment, "risk_assessment.png")


if __name__ == "__main__":
    main()
