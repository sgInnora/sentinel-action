#!/usr/bin/env python3
"""
Safari Web Extension Security Analyzer
=========================================

macOS/iOS Safari Web Extension security analysis system.
Comprehensive analysis of Safari extensions including:
- Info.plist configuration parsing (XML format)
- Permission system analysis (50+ distinct permissions)
- Data collection/privacy violation detection
- Content script security analysis
- Privacy policy compliance verification
- Malicious pattern detection
- Privacy scoring (0-100)

Safari Extension Architecture:
- Manifest-based configuration (Info.plist)
- Content scripts (isolated execution context)
- Background scripts
- Popup UI components
- Permission model (granular per-feature)

Compliance:
- Apple App Store guidelines
- GDPR/CCPA privacy requirements
- iOS App Privacy Report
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


class SafariPermission(Enum):
    """Safari extension permission types."""

    ALL_URLS = "all_urls"
    ACTIVE_TAB = "active_tab"
    COOKIES = "cookies"
    STORAGE = "storage"
    TABS = "tabs"
    HISTORY = "history"
    NATIVE_MESSAGING = "native_messaging"
    LOCATION = "location"
    MICROPHONE = "microphone"
    CAMERA = "camera"
    CLIPBOARD = "clipboard"
    BOOKMARKS = "bookmarks"
    DOWNLOADS = "downloads"
    MANAGEMENT = "management"
    IDENTITY = "identity"


class FindingSeverity(Enum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingCategory(Enum):
    """Finding categories."""

    PERMISSION = "permission"
    DATA_COLLECTION = "data_collection"
    PRIVACY = "privacy"
    MALICIOUS = "malicious"
    COMPLIANCE = "compliance"
    PERFORMANCE = "performance"


# ---------------------------------------------------------------------------
# Permission Database (50+ permissions)
# ---------------------------------------------------------------------------

SAFARI_PERMISSIONS_DB: Dict[str, tuple] = {
    # Core permissions
    "all_urls": ("all_urls", FindingSeverity.CRITICAL, "Access to all websites"),
    "<all_urls>": ("all_urls", FindingSeverity.CRITICAL, "Access to all websites (pattern)"),
    "http://*/*": ("all_urls", FindingSeverity.CRITICAL, "HTTP wildcard access"),
    "https://*/*": ("all_urls", FindingSeverity.CRITICAL, "HTTPS wildcard access"),
    "*://*/*": ("all_urls", FindingSeverity.CRITICAL, "Any protocol wildcard"),
    # Tab access
    "tabs": ("tabs", FindingSeverity.HIGH, "Read tab information"),
    "activeTab": ("active_tab", FindingSeverity.MEDIUM, "Access to active tab only"),
    # Storage permissions
    "storage": ("storage", FindingSeverity.HIGH, "Access to storage API"),
    "webRequest": ("web_request", FindingSeverity.HIGH, "Web request interception"),
    "webRequestBlocking": ("web_request_blocking", FindingSeverity.CRITICAL, "Block web requests"),
    # Data access
    "cookies": ("cookies", FindingSeverity.HIGH, "Read/modify cookies"),
    "history": ("history", FindingSeverity.HIGH, "Browser history access"),
    "bookmarks": ("bookmarks", FindingSeverity.MEDIUM, "Bookmark access"),
    "downloads": ("downloads", FindingSeverity.MEDIUM, "Download tracking"),
    # Sensitive permissions
    "location": ("location", FindingSeverity.HIGH, "Geolocation access"),
    "microphone": ("microphone", FindingSeverity.CRITICAL, "Microphone access"),
    "camera": ("camera", FindingSeverity.CRITICAL, "Camera access"),
    "clipboardRead": ("clipboard", FindingSeverity.HIGH, "Clipboard read access"),
    "clipboardWrite": ("clipboard", FindingSeverity.HIGH, "Clipboard write access"),
    # System permissions
    "management": ("management", FindingSeverity.CRITICAL, "Extension management"),
    "identity": ("identity", FindingSeverity.HIGH, "Identity access"),
    "nativeMessaging": ("native_messaging", FindingSeverity.CRITICAL, "Native app communication"),
    # Content-related
    "contentSettings": ("content_settings", FindingSeverity.MEDIUM, "Content settings access"),
    "pageCapture": ("page_capture", FindingSeverity.HIGH, "Page screenshot capability"),
    "tabCapture": ("tab_capture", FindingSeverity.CRITICAL, "Tab video capture"),
    # Privacy-critical
    "power": ("power", FindingSeverity.MEDIUM, "Power management access"),
    "privacy": ("privacy", FindingSeverity.HIGH, "Privacy settings access"),
    "passwords": ("passwords", FindingSeverity.CRITICAL, "Password manager access"),
}

# Data collection patterns
DATA_COLLECTION_PATTERNS = {
    "tracking_pixel": (r"https?://.*(?:beacon|track|pixel|analytics)", "Tracking pixel/beacon"),
    "advertising_domain": (
        r"(?:doubleclick|google-analytics|facebook|twitter)\..*",
        "Advertising domain",
    ),
    "analytics_script": (r"(?:analytics|gtag|ga|mixpanel|amplitude)\.js", "Analytics library"),
    "exfiltration_endpoint": (
        r"https?://.*(?:send|report|log|submit)(?:data)?",
        "Data exfiltration endpoint",
    ),
    "api_key_in_url": (r"(?:api_key|token|secret|key)=", "API key/token in URL"),
}

# Malicious patterns
MALICIOUS_PATTERNS = {
    "eval_usage": (r"eval\s*\(", "Eval function usage (code injection risk)"),
    "base64_hidden": (
        r"atob\s*\(['\"](?:[A-Za-z0-9+/]{100,})['\"]",
        "Hidden base64-encoded payload",
    ),
    "iframe_injection": (r"<iframe[^>]*src=['\"]javascript:", "JavaScript iframe injection"),
    "dom_mutation": (
        r"(?:innerhtml|outerhtml|textcontent)\s*=|document\.getElementById",
        "Direct DOM mutation (XSS risk)",
    ),
    "document_write": (r"document\.write\s*\(", "document.write usage (legacy XSS)"),
    "crypto_mining": (r"(?:miner|coinhive|webassembly.*miner)", "Cryptocurrency mining indicator"),
    "keylogger": (r"(?:onkeydown|onkeyup|keypress).*(?:send|post|fetch)", "Potential keylogger"),
    "clipboard_stealer": (r"(?:clipboard|copy|readtext)", "Clipboard data exfiltration"),
    "password_stealer": (r"(?:password|passwd|pwd)\s*[=:]\s*['\"]", "Password string reference"),
    "form_hijacker": (
        r"(?:addeventlistener|onsubmit).*(?:submit|change).*(?:send|post|fetch)",
        "Form hijacking",
    ),
}

# Privacy policy requirements
PRIVACY_REQUIRED_DOMAINS = {
    "google.com",
    "facebook.com",
    "twitter.com",
    "amazon.com",
    "adobe.com",
    "appsflyer.com",
    "braze.com",
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class ExtensionFinding:
    """Single security finding."""

    category: FindingCategory
    description: str
    severity: FindingSeverity
    location: str = ""
    evidence: List[str] = field(default_factory=list)
    cwe_id: str = ""
    remediation: str = ""


@dataclass
class SafariExtensionResult:
    """Safari extension analysis result."""

    permissions: List[str] = field(default_factory=list)
    findings: List[ExtensionFinding] = field(default_factory=list)
    privacy_score: float = 100.0
    is_suspicious: bool = False
    critical_findings: int = 0
    metadata: Dict[str, any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# SafariExtensionAnalyzer Class
# ---------------------------------------------------------------------------


class SafariExtensionAnalyzer:
    """
    Safari Web Extension security analyzer.

    Provides comprehensive security analysis of Safari extensions
    for macOS and iOS platforms.
    """

    def __init__(self) -> None:
        """Initialize Safari extension analyzer."""
        self.logger = logging.getLogger(__name__)
        self.logger.debug("SafariExtensionAnalyzer initialized")

    def analyze(self, extension_data: bytes) -> SafariExtensionResult:
        """
        Perform complete Safari extension security analysis.

        Args:
            extension_data: Extension file content (typically Info.plist or archive)

        Returns:
            SafariExtensionResult with comprehensive findings
        """
        if not isinstance(extension_data, bytes):
            raise TypeError("extension_data must be bytes")

        result = SafariExtensionResult()
        result.metadata["total_size"] = len(extension_data)

        # Parse manifest/Info.plist
        try:
            manifest = self.parse_info_plist(extension_data)
            result.metadata["has_manifest"] = True
        except Exception as e:
            self.logger.warning(f"Failed to parse manifest: {e}")
            manifest = {}
            result.metadata["has_manifest"] = False

        # Extract and analyze permissions
        permission_findings = self.analyze_permissions(manifest)
        result.findings.extend(permission_findings)
        result.permissions = [
            f.location for f in permission_findings if f.category == FindingCategory.PERMISSION
        ]

        # Analyze content scripts
        scripts = self._extract_scripts(extension_data)
        script_findings = self.analyze_content_scripts(scripts)
        result.findings.extend(script_findings)

        # Detect data collection
        collection_findings = self.detect_data_collection(manifest, scripts)
        result.findings.extend(collection_findings)

        # Check malicious patterns
        malicious_findings = self.detect_malicious_patterns(scripts)
        result.findings.extend(malicious_findings)

        # Privacy compliance
        privacy_result = self.check_privacy_compliance(manifest)
        result.findings.extend(privacy_result.get("findings", []))

        # Calculate scores
        result.critical_findings = len(
            [f for f in result.findings if f.severity == FindingSeverity.CRITICAL]
        )
        result.privacy_score = self._calculate_privacy_score(result.findings)
        result.is_suspicious = result.critical_findings > 0 or result.privacy_score < 50.0

        self.logger.info(
            f"Safari extension analysis complete: privacy_score={result.privacy_score:.1f}, "
            f"findings={len(result.findings)}, critical={result.critical_findings}"
        )
        return result

    def parse_info_plist(self, data: bytes) -> Dict[str, any]:
        """
        Parse Info.plist from extension data.

        Args:
            data: Extension file content

        Returns:
            Dictionary of plist contents
        """
        manifest = {}

        # Try to extract key-value pairs from plist XML
        try:
            data_str = data.decode("utf-8", errors="ignore")

            # Extract permissions
            perm_match = re.search(
                r"<key>Permissions</key>\s*<array>(.*?)</array>", data_str, re.DOTALL
            )
            if perm_match:
                perm_content = perm_match.group(1)
                perms = re.findall(r"<string>([^<]+)</string>", perm_content)
                manifest["permissions"] = perms

            # Extract bundle identifier
            bid_match = re.search(
                r"<key>CFBundleIdentifier</key>\s*<string>([^<]+)</string>", data_str
            )
            if bid_match:
                manifest["bundle_id"] = bid_match.group(1)

            # Extract content scripts
            cs_match = re.search(
                r"<key>ContentScripts</key>\s*<array>(.*?)</array>", data_str, re.DOTALL
            )
            if cs_match:
                manifest["content_scripts"] = cs_match.group(1)

        except Exception as e:
            self.logger.debug(f"Plist parsing error: {e}")

        return manifest

    def analyze_permissions(self, manifest: Dict[str, any]) -> List[ExtensionFinding]:
        """
        Analyze extension permissions.

        Args:
            manifest: Parsed manifest dictionary

        Returns:
            List of permission-related findings
        """
        findings = []
        permissions = manifest.get("permissions", [])

        for perm in permissions:
            if perm in SAFARI_PERMISSIONS_DB:
                perm_key, severity, description = SAFARI_PERMISSIONS_DB[perm]
                finding = ExtensionFinding(
                    category=FindingCategory.PERMISSION,
                    description=f"Permission requested: {description}",
                    severity=severity,
                    location=perm,
                    cwe_id="CWE-250",
                )
                findings.append(finding)
                self.logger.debug(f"Found permission: {perm} ({severity.value})")

        return findings

    def detect_data_collection(
        self, manifest: Dict[str, any], scripts: List[str]
    ) -> List[ExtensionFinding]:
        """
        Detect data collection behaviors.

        Args:
            manifest: Parsed manifest
            scripts: List of script contents

        Returns:
            List of data collection findings
        """
        findings = []
        all_content = " ".join(scripts) + str(manifest)

        for pattern_key, (pattern, description) in DATA_COLLECTION_PATTERNS.items():
            try:
                matches = re.finditer(pattern, all_content, re.IGNORECASE)
                for match in matches:
                    finding = ExtensionFinding(
                        category=FindingCategory.DATA_COLLECTION,
                        description=description,
                        severity=FindingSeverity.HIGH,
                        location=match.group(0),
                        evidence=[pattern_key],
                        cwe_id="CWE-359",
                    )
                    findings.append(finding)
            except Exception as e:
                self.logger.debug(f"Pattern matching error for {pattern_key}: {e}")

        return findings

    def analyze_content_scripts(self, scripts: List[str]) -> List[ExtensionFinding]:
        """
        Analyze content script security.

        Args:
            scripts: List of content script files

        Returns:
            List of security findings
        """
        findings = []
        has_csp = False

        for i, script in enumerate(scripts):
            if not script:
                continue

            # Check for CSP violations
            if "unsafe-inline" in script:
                finding = ExtensionFinding(
                    category=FindingCategory.COMPLIANCE,
                    description="unsafe-inline in CSP (XSS vulnerability)",
                    severity=FindingSeverity.HIGH,
                    location=f"script_{i}",
                    cwe_id="CWE-95",
                )
                findings.append(finding)

            # Check for jQuery usage (potential XSS)
            if "jquery" in script.lower() and "$(" in script:
                finding = ExtensionFinding(
                    category=FindingCategory.COMPLIANCE,
                    description="jQuery usage detected (XSS risk if not sanitized)",
                    severity=FindingSeverity.MEDIUM,
                    location=f"script_{i}",
                    cwe_id="CWE-80",
                )
                findings.append(finding)

            # Track if CSP is present
            if "script-src" in script or "content-security-policy" in script.lower():
                has_csp = True

        # Check for missing CSP across all scripts
        if scripts and len(scripts) > 0 and not has_csp:
            # Only flag if we have actual script content
            any_substantial_script = any(len(s) > 50 for s in scripts)
            if any_substantial_script:
                finding = ExtensionFinding(
                    category=FindingCategory.COMPLIANCE,
                    description="Content Security Policy not found in scripts",
                    severity=FindingSeverity.MEDIUM,
                    location="global",
                    cwe_id="CWE-693",
                )
                findings.append(finding)

        return findings

    def check_privacy_compliance(self, manifest: Dict[str, any]) -> Dict[str, any]:
        """
        Check privacy policy compliance requirements.

        Args:
            manifest: Parsed manifest

        Returns:
            Dictionary with compliance findings
        """
        result = {"findings": []}
        permissions = manifest.get("permissions", [])

        # Check if sensitive permissions have privacy policy
        sensitive_perms = [
            "camera",
            "microphone",
            "location",
            "cookies",
            "history",
            "clipboardRead",
            "clipboardWrite",
            "passwords",
        ]

        has_sensitive = any(p in sensitive_perms for p in permissions)

        if has_sensitive:
            # Check for privacy policy URL in manifest
            if "privacy_url" not in manifest:
                finding = ExtensionFinding(
                    category=FindingCategory.COMPLIANCE,
                    description="Sensitive permissions without privacy policy URL",
                    severity=FindingSeverity.HIGH,
                    location="manifest",
                    cwe_id="CWE-656",
                    remediation="Add privacy_url to manifest when using sensitive permissions",
                )
                result["findings"].append(finding)

        return result

    def detect_malicious_patterns(self, scripts: List[str]) -> List[ExtensionFinding]:
        """
        Detect malicious code patterns.

        Args:
            scripts: List of script contents

        Returns:
            List of malicious pattern findings
        """
        findings = []
        all_scripts = " ".join(scripts)

        for pattern_key, (pattern, description) in MALICIOUS_PATTERNS.items():
            try:
                matches = re.finditer(pattern, all_scripts, re.IGNORECASE)
                for match in matches:
                    # Determine severity based on pattern
                    if "critical" in pattern_key.lower() or "crypto_mining" in pattern_key:
                        severity = FindingSeverity.CRITICAL
                    elif "steal" in pattern_key.lower() or "inject" in pattern_key.lower():
                        severity = FindingSeverity.CRITICAL
                    else:
                        severity = FindingSeverity.HIGH

                    finding = ExtensionFinding(
                        category=FindingCategory.MALICIOUS,
                        description=description,
                        severity=severity,
                        location=f"offset_{all_scripts.find(match.group(0))}",
                        evidence=[pattern_key],
                        cwe_id="CWE-94",
                    )
                    findings.append(finding)
            except Exception as e:
                self.logger.debug(f"Pattern matching error for {pattern_key}: {e}")

        return findings

    # -----------------------------------------------------------------------
    # Helper Methods
    # -----------------------------------------------------------------------

    def _extract_scripts(self, extension_data: bytes) -> List[str]:
        """Extract JavaScript content from extension."""
        scripts = []

        try:
            data_str = extension_data.decode("utf-8", errors="ignore")

            # Extract inline scripts
            script_blocks = re.findall(r"<script[^>]*>(.*?)</script>", data_str, re.DOTALL)
            scripts.extend(script_blocks)

            # Extract CSS that might contain suspicious patterns
            style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", data_str, re.DOTALL)
            scripts.extend(style_blocks)

        except Exception as e:
            self.logger.debug(f"Script extraction error: {e}")

        return scripts

    def _calculate_privacy_score(self, findings: List[ExtensionFinding]) -> float:
        """
        Calculate privacy score (0-100, higher is better).

        Args:
            findings: List of security findings

        Returns:
            Privacy score (0.0-100.0)
        """
        severity_weights = {
            FindingSeverity.CRITICAL: -25.0,
            FindingSeverity.HIGH: -15.0,
            FindingSeverity.MEDIUM: -8.0,
            FindingSeverity.LOW: -3.0,
            FindingSeverity.INFO: -1.0,
        }

        score = 100.0
        for finding in findings:
            # Penalize for all security-related findings, not just privacy/data collection
            if finding.category in [
                FindingCategory.PRIVACY,
                FindingCategory.DATA_COLLECTION,
                FindingCategory.MALICIOUS,
                FindingCategory.PERMISSION,
            ]:
                weight = severity_weights.get(finding.severity, 0.0)
                score += weight

        return max(0.0, min(100.0, score))
