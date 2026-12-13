#!/usr/bin/env python3
"""
WidgetKit Security Analyzer
===========================

Analysis of WidgetKit extensions for security and privacy issues.
Comprehensive analysis including:
- Widget extension identification
- Shared data container security checks
- Timeline Provider analysis
- App Intent security evaluation
- Data leakage risk detection (sensitive data in widgets)
- App Group permission audit

WidgetKit Architecture:
- Widget extension bundles
- Shared data containers (App Groups)
- Timeline provider for content updates
- App Intent framework integration
- SmallApp widgets for watchOS/tvOS

Security Focus:
- Sensitive data exposure in widget displays
- App Group access control
- Intent parameter validation
- Container sandboxing
- Privacy policy compliance
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class WidgetType(Enum):
    """Widget extension types."""

    LOCK_SCREEN = "lock_screen"
    HOME_SCREEN = "home_screen"
    NOTIFICATION_CENTER = "notification_center"
    SMARTSTACK = "smartstack"
    WATCH = "watch"
    TV = "tv"
    UNKNOWN = "unknown"


class DataSensitivity(Enum):
    """Data sensitivity levels."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    SECRET = "secret"


class FindingSeverity(Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ---------------------------------------------------------------------------
# Sensitive Data Patterns
# ---------------------------------------------------------------------------

SENSITIVE_DATA_PATTERNS = {
    r"password": (DataSensitivity.SECRET, FindingSeverity.CRITICAL),
    r"api[_\s]*key": (DataSensitivity.SECRET, FindingSeverity.CRITICAL),
    r"token|secret": (DataSensitivity.SECRET, FindingSeverity.CRITICAL),
    r"credit[_\s]*card|ssn": (DataSensitivity.SECRET, FindingSeverity.CRITICAL),
    r"private[_\s]*key": (DataSensitivity.SECRET, FindingSeverity.CRITICAL),
    r"phone|email|address": (DataSensitivity.CONFIDENTIAL, FindingSeverity.HIGH),
    r"health|medical|medication": (DataSensitivity.CONFIDENTIAL, FindingSeverity.HIGH),
    r"location|gps": (DataSensitivity.CONFIDENTIAL, FindingSeverity.HIGH),
    r"account|user.*id": (DataSensitivity.CONFIDENTIAL, FindingSeverity.MEDIUM),
    r"auth.*token": (DataSensitivity.SECRET, FindingSeverity.CRITICAL),
}

WIDGET_DISPLAY_PATTERNS = {
    r"widget.*display": "Widget display call",
    r"timeline.*entry": "Timeline entry definition",
    r"app.*intent": "App Intent usage",
    r"preview.*data": "Preview data generation",
    r"@main.*widget": "Main widget definition",
}

UNSAFE_PATTERNS = {
    r"force.*unwrap.*widget": ("Force unwrap in widget context", FindingSeverity.HIGH),
    r"unsafe.*shared.*container": ("Unsafe shared container access", FindingSeverity.HIGH),
    r"hardcoded.*password|secret": ("Hardcoded credentials", FindingSeverity.CRITICAL),
    r"keychain.*disabled": ("Keychain security disabled", FindingSeverity.HIGH),
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class WidgetExtension:
    """Widget extension definition."""

    bundle_id: str
    widget_type: WidgetType
    target_name: str = ""
    min_os_version: str = ""
    requires_payment: bool = False
    supports_interactive: bool = False


@dataclass
class SharedDataContainer:
    """Shared data container configuration."""

    app_group_id: str
    container_path: str
    access_level: str = "group"
    file_protection: str = "complete"
    has_encryption: bool = False
    is_accessible_from_widget: bool = True


@dataclass
class TimelineProvider:
    """Timeline provider analysis."""

    provider_name: str
    update_frequency: Optional[str] = None
    supports_push: bool = False
    requires_network: bool = False
    uses_persistent_cache: bool = False


@dataclass
class AppIntent:
    """App Intent definition."""

    intent_name: str
    parameters: List[str] = field(default_factory=list)
    requires_authentication: bool = False
    has_privacy_check: bool = False


@dataclass
class SecurityFinding:
    """Single security finding."""

    category: str
    description: str
    severity: FindingSeverity
    location: str = ""
    data_sensitivity: Optional[DataSensitivity] = None
    evidence: List[str] = field(default_factory=list)
    cwe_id: str = ""
    remediation: str = ""


@dataclass
class WidgetKitAnalysisResult:
    """WidgetKit analysis result."""

    widgets: List[WidgetExtension] = field(default_factory=list)
    shared_containers: List[SharedDataContainer] = field(default_factory=list)
    timeline_providers: List[TimelineProvider] = field(default_factory=list)
    app_intents: List[AppIntent] = field(default_factory=list)
    findings: List[SecurityFinding] = field(default_factory=list)
    total_widgets: int = 0
    total_app_groups: int = 0
    sensitive_data_found: int = 0
    unsafe_displays: int = 0
    data_leakage_risk_score: float = 0.0
    privacy_compliance_score: float = 100.0
    metadata: Dict[str, any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# WidgetKitAnalyzer Class
# ---------------------------------------------------------------------------


class WidgetKitAnalyzer:
    """
    WidgetKit security analyzer.

    Analyzes WidgetKit extensions for security and privacy issues,
    focusing on data exposure and sandbox violations.
    """

    def __init__(self) -> None:
        """Initialize WidgetKit analyzer."""
        self.logger = logging.getLogger(__name__)
        self.logger.debug("WidgetKitAnalyzer initialized")

    def analyze(self, project_content: str) -> WidgetKitAnalysisResult:
        """
        Perform complete WidgetKit security analysis.

        Args:
            project_content: Project configuration content (plist, xcconfig, Swift code)

        Returns:
            WidgetKitAnalysisResult with comprehensive findings
        """
        if not isinstance(project_content, str):
            raise TypeError("project_content must be str")

        result = WidgetKitAnalysisResult()
        result.metadata["content_size"] = len(project_content)

        # Identify widgets
        widgets = self._identify_widgets(project_content)
        result.widgets.extend(widgets)
        result.total_widgets = len(widgets)

        # Extract shared data containers
        containers = self._extract_shared_containers(project_content)
        result.shared_containers.extend(containers)
        result.total_app_groups = len(containers)

        # Analyze timeline providers
        providers = self._analyze_timeline_providers(project_content)
        result.timeline_providers.extend(providers)

        # Analyze app intents
        intents = self._analyze_app_intents(project_content)
        result.app_intents.extend(intents)

        # Check for sensitive data exposure
        data_findings = self._check_data_exposure(project_content)
        result.findings.extend(data_findings)
        result.sensitive_data_found = len(data_findings)

        # Analyze shared container security
        container_findings = self._analyze_container_security(containers, project_content)
        result.findings.extend(container_findings)

        # Check App Intent security
        intent_findings = self._audit_app_intents(intents, project_content)
        result.findings.extend(intent_findings)

        # Analyze timeline provider security
        timeline_findings = self._audit_timeline_security(providers, project_content)
        result.findings.extend(timeline_findings)

        # Check for unsafe patterns
        unsafe_findings = self._find_unsafe_patterns(project_content)
        result.findings.extend(unsafe_findings)

        # Calculate scores
        result.data_leakage_risk_score = self._calculate_leakage_risk(data_findings)
        result.privacy_compliance_score = self._calculate_compliance_score(
            data_findings,
            container_findings,
            result.total_widgets,
        )

        self.logger.info(
            f"WidgetKit analysis complete: widgets={result.total_widgets}, "
            f"app_groups={result.total_app_groups}, "
            f"findings={len(result.findings)}, "
            f"leakage_risk={result.data_leakage_risk_score:.1f}"
        )
        return result

    def _identify_widgets(self, content: str) -> List[WidgetExtension]:
        """
        Identify widget extensions.

        Args:
            content: Project content

        Returns:
            List of widget extensions
        """
        widgets = []

        # Look for widget configuration
        widget_patterns = {
            "lock.*screen": WidgetType.LOCK_SCREEN,
            "home.*screen": WidgetType.HOME_SCREEN,
            "notification.*center": WidgetType.NOTIFICATION_CENTER,
            "smartstack": WidgetType.SMARTSTACK,
            "watch.*kit": WidgetType.WATCH,
            "tvos": WidgetType.TV,
        }

        for pattern, widget_type in widget_patterns.items():
            if re.search(pattern, content, re.IGNORECASE):
                widget = WidgetExtension(
                    bundle_id=f"com.app.widget.{widget_type.value}",
                    widget_type=widget_type,
                    target_name=f"{widget_type.value}_widget",
                )

                # Check for payment requirement
                if re.search(r"requires.*payment|paid.*widget", content, re.IGNORECASE):
                    widget.requires_payment = True

                # Check for interactive support
                if re.search(r"interactive|selectable", content, re.IGNORECASE):
                    widget.supports_interactive = True

                widgets.append(widget)

        return widgets

    def _extract_shared_containers(self, content: str) -> List[SharedDataContainer]:
        """
        Extract shared data container configurations.

        Args:
            content: Project content

        Returns:
            List of shared containers
        """
        containers = []

        # Look for App Groups
        app_group_pattern = r"(?:app[_\s]*group|app\.group|AppGroups?).*?(?:group\.)?([\w.]+)"
        matches = re.finditer(app_group_pattern, content, re.IGNORECASE)

        for match in matches:
            group_id = match.group(1) if match.lastindex else "unknown"
            container = SharedDataContainer(
                app_group_id=f"group.{group_id}",
                container_path=f"/var/mobile/Containers/Shared/AppGroup/{group_id}/",
                access_level="group",
            )

            # Check for encryption
            if re.search(
                r"encrypt|secure|protected",
                content[max(0, match.start() - 100) : match.end() + 100],
                re.IGNORECASE,
            ):
                container.has_encryption = True

            containers.append(container)

        return containers

    def _analyze_timeline_providers(self, content: str) -> List[TimelineProvider]:
        """
        Analyze timeline provider configurations.

        Args:
            content: Project content

        Returns:
            List of timeline providers
        """
        providers = []

        # Look for timeline provider
        if re.search(r"TimelineProvider|timeline.*provider", content, re.IGNORECASE):
            provider = TimelineProvider(provider_name="DefaultTimelineProvider")

            # Check update frequency
            freq_patterns = {
                r"5\s*minutes?": "5m",
                r"hourly|hour": "1h",
                r"daily|day": "1d",
                r"never": "manual",
            }
            for pattern, freq in freq_patterns.items():
                if re.search(pattern, content, re.IGNORECASE):
                    provider.update_frequency = freq
                    break

            # Check for push support
            if re.search(r"pushNotification|push.*update", content, re.IGNORECASE):
                provider.supports_push = True

            # Check network requirement
            if re.search(r"urlSession|network|api.*call", content, re.IGNORECASE):
                provider.requires_network = True

            # Check caching
            if re.search(r"cache|userDefaults|persistent", content, re.IGNORECASE):
                provider.uses_persistent_cache = True

            providers.append(provider)

        return providers

    def _analyze_app_intents(self, content: str) -> List[AppIntent]:
        """
        Analyze App Intent definitions.

        Args:
            content: Project content

        Returns:
            List of app intents
        """
        intents = []

        # Look for App Intent declarations
        intent_pattern = r"(?:struct|class)\s+(\w+)\s*(?::\s*AppIntent|implements.*AppIntent)"
        matches = re.finditer(intent_pattern, content, re.IGNORECASE)

        for match in matches:
            intent_name = match.group(1)
            intent = AppIntent(intent_name=intent_name)

            # Extract parameters
            context_start = match.start()
            context_end = min(match.end() + 500, len(content))
            context = content[context_start:context_end]

            params = re.findall(r"@Parameter.*?var\s+(\w+)", context, re.IGNORECASE | re.DOTALL)
            intent.parameters.extend(params)

            # Check for auth
            if re.search(r"requiresAuthentication|requiresSecure", context, re.IGNORECASE):
                intent.requires_authentication = True

            # Check for privacy
            if re.search(r"privacy|private|sensitive", context, re.IGNORECASE):
                intent.has_privacy_check = True

            intents.append(intent)

        return intents[:10]  # Limit to 10 intents

    def _check_data_exposure(self, content: str) -> List[SecurityFinding]:
        """
        Check for sensitive data exposure in widgets.

        Args:
            content: Project content

        Returns:
            List of data exposure findings
        """
        findings = []

        for pattern, (sensitivity, severity) in SENSITIVE_DATA_PATTERNS.items():
            matches = re.finditer(pattern, content, re.IGNORECASE)
            for match in matches:
                # Check if in widget display context
                context_start = max(0, match.start() - 200)
                context_end = min(match.end() + 200, len(content))
                context = content[context_start:context_end]

                if re.search(r"widget|display|preview|timeline|Text\(", context, re.IGNORECASE):
                    finding = SecurityFinding(
                        category="sensitive_data_exposure",
                        description=f"Sensitive data ({sensitivity.value}) exposed in widget display",
                        severity=severity,
                        data_sensitivity=sensitivity,
                        location=f"offset_{match.start()}",
                        evidence=[match.group(0)],
                        cwe_id="CWE-359",
                        remediation="Move sensitive data outside widget display, use placeholder values",
                    )
                    findings.append(finding)

        return findings[:20]  # Limit findings

    def _analyze_container_security(
        self, containers: List[SharedDataContainer], content: str
    ) -> List[SecurityFinding]:
        """
        Analyze shared container security.

        Args:
            containers: Shared containers
            content: Project content

        Returns:
            List of findings
        """
        findings = []

        for container in containers:
            # Check for file protection
            if container.file_protection not in ["complete", "completeUnlessOpen"]:
                finding = SecurityFinding(
                    category="weak_file_protection",
                    description=f"App Group {container.app_group_id} using weak file protection",
                    severity=FindingSeverity.HIGH,
                    location=container.app_group_id,
                    evidence=[container.file_protection],
                    cwe_id="CWE-200",
                    remediation="Set file protection to 'complete' or 'completeUnlessOpen'",
                )
                findings.append(finding)

            # Check for encryption
            if not container.has_encryption:
                finding = SecurityFinding(
                    category="missing_encryption",
                    description=f"App Group {container.app_group_id} data not encrypted",
                    severity=FindingSeverity.MEDIUM,
                    location=container.app_group_id,
                    cwe_id="CWE-311",
                    remediation="Implement encryption for shared container data",
                )
                findings.append(finding)

        return findings

    def _audit_app_intents(self, intents: List[AppIntent], content: str) -> List[SecurityFinding]:
        """
        Audit App Intent security.

        Args:
            intents: App intents
            content: Project content

        Returns:
            List of findings
        """
        findings = []

        for intent in intents:
            # Check for parameter validation
            if len(intent.parameters) > 0:
                if not re.search(r"validate|check|guard.*parameter", content, re.IGNORECASE):
                    finding = SecurityFinding(
                        category="missing_validation",
                        description=f"App Intent '{intent.intent_name}' parameters not validated",
                        severity=FindingSeverity.MEDIUM,
                        location=intent.intent_name,
                        evidence=intent.parameters,
                        cwe_id="CWE-20",
                    )
                    findings.append(finding)

            # Check for auth on sensitive intents
            if "delete" in intent.intent_name.lower() or "payment" in intent.intent_name.lower():
                if not intent.requires_authentication:
                    finding = SecurityFinding(
                        category="missing_authentication",
                        description=f"Sensitive intent '{intent.intent_name}' lacks authentication",
                        severity=FindingSeverity.HIGH,
                        location=intent.intent_name,
                        cwe_id="CWE-862",
                    )
                    findings.append(finding)

        return findings

    def _audit_timeline_security(
        self, providers: List[TimelineProvider], content: str
    ) -> List[SecurityFinding]:
        """
        Audit timeline provider security.

        Args:
            providers: Timeline providers
            content: Project content

        Returns:
            List of findings
        """
        findings = []

        for provider in providers:
            # Check for network without validation
            if provider.requires_network:
                if not re.search(r"urlSession.*validate|certificate.*pin", content, re.IGNORECASE):
                    finding = SecurityFinding(
                        category="network_security",
                        description="Timeline provider requires network without SSL pinning",
                        severity=FindingSeverity.MEDIUM,
                        location=provider.provider_name,
                        cwe_id="CWE-295",
                    )
                    findings.append(finding)

        return findings

    def _find_unsafe_patterns(self, content: str) -> List[SecurityFinding]:
        """
        Find unsafe patterns.

        Args:
            content: Project content

        Returns:
            List of findings
        """
        findings = []

        for pattern, (desc, severity) in UNSAFE_PATTERNS.items():
            if re.search(pattern, content, re.IGNORECASE):
                finding = SecurityFinding(
                    category="unsafe_pattern",
                    description=desc,
                    severity=severity,
                    cwe_id="CWE-682",
                )
                findings.append(finding)

        return findings

    def _calculate_leakage_risk(self, data_findings: List[SecurityFinding]) -> float:
        """
        Calculate data leakage risk score.

        Args:
            data_findings: Data exposure findings

        Returns:
            Risk score (0-100)
        """
        if not data_findings:
            return 0.0

        score = 0.0
        for finding in data_findings:
            if finding.data_sensitivity == DataSensitivity.SECRET:
                score += 25.0
            elif finding.data_sensitivity == DataSensitivity.CONFIDENTIAL:
                score += 15.0
            else:
                score += 5.0

        return min(100.0, score)

    def _calculate_compliance_score(
        self,
        data_findings: List[SecurityFinding],
        container_findings: List[SecurityFinding],
        total_widgets: int,
    ) -> float:
        """
        Calculate privacy compliance score.

        Args:
            data_findings: Data exposure findings
            container_findings: Container security findings
            total_widgets: Total widget count

        Returns:
            Compliance score (0-100)
        """
        score = 100.0

        # Deduct for sensitive data exposure
        critical_data = len([f for f in data_findings if f.severity == FindingSeverity.CRITICAL])
        score -= critical_data * 20.0

        # Deduct for container issues
        score -= len(container_findings) * 5.0

        # Deduct if many widgets (complexity risk)
        if total_widgets > 5:
            score -= 10.0

        return max(0.0, min(100.0, score))

    # -----------------------------------------------------------------------
    # Helper Methods
    # -----------------------------------------------------------------------

    def get_summary(self, result: WidgetKitAnalysisResult) -> Dict[str, any]:
        """
        Generate analysis summary.

        Args:
            result: Analysis result

        Returns:
            Summary dictionary
        """
        return {
            "total_widgets": result.total_widgets,
            "widget_types": list(set(w.widget_type.value for w in result.widgets)),
            "total_app_groups": result.total_app_groups,
            "timeline_providers": len(result.timeline_providers),
            "app_intents": len(result.app_intents),
            "sensitive_data_found": result.sensitive_data_found,
            "total_findings": len(result.findings),
            "data_leakage_risk": f"{result.data_leakage_risk_score:.1f}",
            "privacy_compliance_score": f"{result.privacy_compliance_score:.1f}",
        }
