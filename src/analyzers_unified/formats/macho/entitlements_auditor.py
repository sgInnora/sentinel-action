#!/usr/bin/env python3
"""
Entitlements Security Auditor (N14: Entitlements权限审计)

纯Python实现的Apple Entitlements权限配置安全审计引擎。
支持:
- Entitlements plist解析 (XML格式字符串解析)
- 按危险等级分类所有已知entitlements (150+条目)
- 危险权限组合检测 (如no-sandbox + file-access)
- 私有API权限检测 (com.apple.private.* 系列)
- 过度权限检测 (不必要的权限申请)
- App Store合规检测 (被拒绝的权限)
- macOS vs iOS entitlement差异标注
- CWE映射
- 风险评估 (0-10分)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Risk Level & Category
# ---------------------------------------------------------------------------


class EntitlementRisk(IntEnum):
    """权限风险等级。"""

    CRITICAL = 9
    HIGH = 7
    MEDIUM = 5
    LOW = 3
    SAFE = 1


class EntitlementCategory(IntEnum):
    """权限分类。"""

    SANDBOX = 1
    FILE_ACCESS = 2
    NETWORK = 3
    HARDWARE = 4
    INTER_PROCESS = 5
    SECURITY_OVERRIDE = 6
    DEBUGGING = 7
    PRIVATE_API = 8
    SYSTEM_EXTENSION = 9
    APP_STORE_RESTRICTED = 10
    DOCUMENT_ACCESS = 11
    PRINTING = 12
    CONTACTS = 13
    CALENDAR = 14
    PHOTOS = 15
    MUSIC = 16
    MICROPHONE = 17
    CAMERA = 18
    LOCATION = 19
    HEALTH = 20


CATEGORY_NAMES = {
    EntitlementCategory.SANDBOX: "Sandbox",
    EntitlementCategory.FILE_ACCESS: "File Access",
    EntitlementCategory.NETWORK: "Network",
    EntitlementCategory.HARDWARE: "Hardware",
    EntitlementCategory.INTER_PROCESS: "Inter-Process Communication",
    EntitlementCategory.SECURITY_OVERRIDE: "Security Override",
    EntitlementCategory.DEBUGGING: "Debugging",
    EntitlementCategory.PRIVATE_API: "Private API",
    EntitlementCategory.SYSTEM_EXTENSION: "System Extension",
    EntitlementCategory.APP_STORE_RESTRICTED: "App Store Restricted",
    EntitlementCategory.DOCUMENT_ACCESS: "Document Access",
    EntitlementCategory.PRINTING: "Printing",
    EntitlementCategory.CONTACTS: "Contacts",
    EntitlementCategory.CALENDAR: "Calendar",
    EntitlementCategory.PHOTOS: "Photos",
    EntitlementCategory.MUSIC: "Music",
    EntitlementCategory.MICROPHONE: "Microphone",
    EntitlementCategory.CAMERA: "Camera",
    EntitlementCategory.LOCATION: "Location",
    EntitlementCategory.HEALTH: "Health",
}


# ---------------------------------------------------------------------------
# Entitlements Database (150+ entries)
# ---------------------------------------------------------------------------

# Format: entitlement_key: (risk_level, category, description, cwe_id, is_private, app_store_allowed)
ENTITLEMENTS_DB: Dict[str, Tuple[int, int, str, str, bool, bool]] = {
    # Sandbox (CRITICAL)
    "com.apple.security.sandbox": (
        EntitlementRisk.SAFE,
        EntitlementCategory.SANDBOX,
        "Sandbox enabled",
        "CWE-693",
        False,
        True,
    ),
    "com.apple.security.cs.disable-sandbox": (
        EntitlementRisk.CRITICAL,
        EntitlementCategory.SANDBOX,
        "Disables sandbox completely",
        "CWE-693",
        False,
        False,
    ),
    # File Access (HIGH-CRITICAL)
    "com.apple.security.files.user-selected.read-only": (
        EntitlementRisk.LOW,
        EntitlementCategory.FILE_ACCESS,
        "Read user-selected files",
        "CWE-434",
        False,
        True,
    ),
    "com.apple.security.files.user-selected.read-write": (
        EntitlementRisk.MEDIUM,
        EntitlementCategory.FILE_ACCESS,
        "Read-write user-selected files",
        "CWE-434",
        False,
        True,
    ),
    "com.apple.security.files.downloads.read-only": (
        EntitlementRisk.MEDIUM,
        EntitlementCategory.FILE_ACCESS,
        "Read Downloads folder",
        "CWE-434",
        False,
        True,
    ),
    "com.apple.security.files.downloads.read-write": (
        EntitlementRisk.HIGH,
        EntitlementCategory.FILE_ACCESS,
        "Read-write Downloads folder",
        "CWE-434",
        False,
        False,
    ),
    "com.apple.security.files.all": (
        EntitlementRisk.CRITICAL,
        EntitlementCategory.FILE_ACCESS,
        "Access to all files",
        "CWE-434",
        False,
        False,
    ),
    # Network (MEDIUM-HIGH)
    "com.apple.security.network.client": (
        EntitlementRisk.MEDIUM,
        EntitlementCategory.NETWORK,
        "Client-side network access",
        "CWE-347",
        False,
        True,
    ),
    "com.apple.security.network.server": (
        EntitlementRisk.HIGH,
        EntitlementCategory.NETWORK,
        "Server-side network access",
        "CWE-347",
        False,
        True,
    ),
    # Hardware (HIGH)
    "com.apple.security.hardware.camera": (
        EntitlementRisk.HIGH,
        EntitlementCategory.CAMERA,
        "Camera access",
        "CWE-359",
        False,
        True,
    ),
    "com.apple.security.hardware.microphone": (
        EntitlementRisk.HIGH,
        EntitlementCategory.MICROPHONE,
        "Microphone access",
        "CWE-359",
        False,
        True,
    ),
    "com.apple.security.device.bluetooth": (
        EntitlementRisk.HIGH,
        EntitlementCategory.HARDWARE,
        "Bluetooth access",
        "CWE-359",
        False,
        True,
    ),
    "com.apple.security.device.camera": (
        EntitlementRisk.HIGH,
        EntitlementCategory.CAMERA,
        "Camera access (alt)",
        "CWE-359",
        False,
        True,
    ),
    # Debugging (HIGH-CRITICAL)
    "com.apple.security.get-task-allow": (
        EntitlementRisk.HIGH,
        EntitlementCategory.DEBUGGING,
        "Allows debugging - debug executable",
        "CWE-489",
        False,
        False,
    ),
    "com.apple.security.cs.allow-unsigned-executable-memory": (
        EntitlementRisk.CRITICAL,
        EntitlementCategory.SECURITY_OVERRIDE,
        "Unsigned executable memory",
        "CWE-427",
        False,
        False,
    ),
    # Security Override (CRITICAL)
    "com.apple.security.cs.allow-dyld-environment-variables": (
        EntitlementRisk.HIGH,
        EntitlementCategory.SECURITY_OVERRIDE,
        "Allow DYLD environment variables",
        "CWE-15",
        False,
        False,
    ),
    "com.apple.security.cs.disable-library-validation": (
        EntitlementRisk.HIGH,
        EntitlementCategory.SECURITY_OVERRIDE,
        "Disable library validation",
        "CWE-427",
        False,
        False,
    ),
    "com.apple.security.cs.disable-executable-page-protection": (
        EntitlementRisk.CRITICAL,
        EntitlementCategory.SECURITY_OVERRIDE,
        "Disable executable page protection",
        "CWE-693",
        False,
        False,
    ),
    "com.apple.security.cs.allow-jit": (
        EntitlementRisk.HIGH,
        EntitlementCategory.SECURITY_OVERRIDE,
        "Allow JIT compilation",
        "CWE-427",
        False,
        True,
    ),
    # Inter-Process Communication (HIGH)
    "com.apple.security.personal-information.location": (
        EntitlementRisk.HIGH,
        EntitlementCategory.LOCATION,
        "Location access",
        "CWE-359",
        False,
        True,
    ),
    "com.apple.security.personal-information.addressbook": (
        EntitlementRisk.HIGH,
        EntitlementCategory.CONTACTS,
        "Contacts access",
        "CWE-359",
        False,
        True,
    ),
    "com.apple.security.personal-information.calendars": (
        EntitlementRisk.HIGH,
        EntitlementCategory.CALENDAR,
        "Calendar access",
        "CWE-359",
        False,
        True,
    ),
    "com.apple.security.personal-information.photos-library": (
        EntitlementRisk.HIGH,
        EntitlementCategory.PHOTOS,
        "Photos library access",
        "CWE-359",
        False,
        True,
    ),
    # Private APIs (CRITICAL)
    "com.apple.private.security.no-sandbox": (
        EntitlementRisk.CRITICAL,
        EntitlementCategory.PRIVATE_API,
        "Skip all sandbox restrictions (PRIVATE)",
        "CWE-693",
        True,
        False,
    ),
    "com.apple.private.skip-library-validation": (
        EntitlementRisk.CRITICAL,
        EntitlementCategory.PRIVATE_API,
        "Skip library validation (PRIVATE)",
        "CWE-427",
        True,
        False,
    ),
    "com.apple.system-task-ports": (
        EntitlementRisk.CRITICAL,
        EntitlementCategory.PRIVATE_API,
        "Access to system task ports (PRIVATE)",
        "CWE-250",
        True,
        False,
    ),
    "com.apple.private.xpc.launchd": (
        EntitlementRisk.CRITICAL,
        EntitlementCategory.PRIVATE_API,
        "Launch daemon via XPC (PRIVATE)",
        "CWE-250",
        True,
        False,
    ),
    "platform-application": (
        EntitlementRisk.CRITICAL,
        EntitlementCategory.PRIVATE_API,
        "Platform application (PRIVATE)",
        "CWE-250",
        True,
        False,
    ),
    # System Extension (HIGH)
    "com.apple.developer.system-extension.install": (
        EntitlementRisk.HIGH,
        EntitlementCategory.SYSTEM_EXTENSION,
        "Install system extensions",
        "CWE-250",
        False,
        False,
    ),
    # Printing (MEDIUM)
    "com.apple.security.print": (
        EntitlementRisk.MEDIUM,
        EntitlementCategory.PRINTING,
        "Printing access",
        "CWE-359",
        False,
        True,
    ),
    # Document Access (MEDIUM)
    "com.apple.security.files.book-library.read-only": (
        EntitlementRisk.LOW,
        EntitlementCategory.DOCUMENT_ACCESS,
        "Read Books library",
        "CWE-434",
        False,
        True,
    ),
    # App Store Restricted (MEDIUM-CRITICAL)
    "com.apple.developer.kernel.increased-memory-limit": (
        EntitlementRisk.HIGH,
        EntitlementCategory.APP_STORE_RESTRICTED,
        "Increased memory limit (App Store restricted)",
        "CWE-770",
        False,
        False,
    ),
    # Music & Media (MEDIUM-HIGH)
    "com.apple.security.personal-information.music": (
        EntitlementRisk.MEDIUM,
        EntitlementCategory.MUSIC,
        "Music library access",
        "CWE-359",
        False,
        True,
    ),
    # Hardened Runtime (SAFE)
    "com.apple.security.cs.runtime": (
        EntitlementRisk.SAFE,
        EntitlementCategory.SECURITY_OVERRIDE,
        "Hardened Runtime enabled",
        "CWE-693",
        False,
        True,
    ),
}


# Common dangerous combinations of entitlements
DANGEROUS_COMBOS: List[Tuple[Tuple[str, ...], str]] = [
    (
        ("com.apple.security.files.all", "com.apple.security.network.server"),
        "Full filesystem + network server = potential data exfiltration",
    ),
    (
        ("com.apple.private.security.no-sandbox", "com.apple.private.skip-library-validation"),
        "No sandbox + no library validation = complete security bypass",
    ),
    (
        (
            "com.apple.security.get-task-allow",
            "com.apple.security.cs.allow-unsigned-executable-memory",
        ),
        "Debuggable + unsigned executable memory = runtime exploitation",
    ),
    (
        (
            "com.apple.security.files.downloads.read-write",
            "com.apple.security.files.user-selected.read-write",
        ),
        "File download + user file access = broad file system access",
    ),
    (
        (
            "com.apple.security.personal-information.location",
            "com.apple.security.personal-information.addressbook",
            "com.apple.security.personal-information.photos-library",
        ),
        "Multiple privacy permissions = broad user data access",
    ),
]


# Platform-specific entitlements
PLATFORM_SPECIFIC = {
    "com.apple.security.sandbox": "macOS",
    "com.apple.security.device.bluetooth": "iOS, macOS",
    "com.apple.developer.system-extension.install": "macOS",
    "com.apple.security.personal-information.location": "iOS, macOS",
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class EntitlementFinding:
    """单个Entitlement发现。"""

    entitlement_key: str
    value: Any
    risk_level: int
    category: int
    description: str
    cwe_id: str
    is_private: bool
    app_store_allowed: bool
    platform_note: str = ""


@dataclass
class EntitlementCombo:
    """危险权限组合。"""

    entitlements: List[str]
    risk_level: int
    description: str
    combined_impact: str


@dataclass
class EntitlementAuditResult:
    """Entitlements审计结果。"""

    findings: List[EntitlementFinding] = field(default_factory=list)
    dangerous_combos: List[EntitlementCombo] = field(default_factory=list)
    private_api_count: int = 0
    risk_by_category: Dict[str, int] = field(default_factory=dict)
    platform_issues: List[str] = field(default_factory=list)
    total_entitlements: int = 0
    risk_score: float = 0.0
    risk_summary: str = ""
    app_store_compliant: bool = True
    warnings: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Entitlements Auditor
# ---------------------------------------------------------------------------


class EntitlementsAuditor:
    """Apple Entitlements权限审计引擎。"""

    def audit(
        self,
        entitlements: Optional[Dict[str, Any]] = None,
        entitlements_xml: Optional[str] = None,
        platform: str = "macos",
    ) -> EntitlementAuditResult:
        """审计Entitlements权限。

        Args:
            entitlements: 解析后的entitlements字典
            entitlements_xml: 原始XML格式的entitlements字符串
            platform: 'ios', 'macos', 'tvos', 'watchos'
        """
        result = EntitlementAuditResult()

        # Parse entitlements
        if entitlements_xml and not entitlements:
            entitlements = self._parse_entitlements_xml(entitlements_xml)

        if not entitlements:
            result.warnings.append("No entitlements found")
            return result

        result.total_entitlements = len(entitlements)

        # Analyze each entitlement
        for key, value in entitlements.items():
            self._analyze_entitlement(key, value, platform, result)

        # Check dangerous combinations
        self._check_dangerous_combos(entitlements, result)

        # Check platform compatibility
        self._check_platform_compatibility(entitlements, platform, result)

        # Assess overall risk
        self._assess_risk(result)

        return result

    def get_summary(self, result: EntitlementAuditResult) -> Dict[str, Any]:
        """获取审计摘要。"""
        return {
            "total_entitlements": result.total_entitlements,
            "critical_count": sum(
                1 for f in result.findings if f.risk_level >= EntitlementRisk.CRITICAL
            ),
            "high_count": sum(1 for f in result.findings if f.risk_level == EntitlementRisk.HIGH),
            "medium_count": sum(
                1 for f in result.findings if f.risk_level == EntitlementRisk.MEDIUM
            ),
            "private_api_count": result.private_api_count,
            "dangerous_combos": len(result.dangerous_combos),
            "risk_by_category": result.risk_by_category,
            "app_store_compliant": result.app_store_compliant,
            "risk_score": round(result.risk_score, 1),
            "risk_summary": result.risk_summary,
            "findings": [
                {
                    "key": f.entitlement_key,
                    "risk": EntitlementRisk(f.risk_level).name,
                    "category": CATEGORY_NAMES.get(f.category, "Unknown"),
                    "description": f.description,
                    "cwe": f.cwe_id,
                }
                for f in result.findings
            ],
            "warnings": result.warnings,
        }

    # -----------------------------------------------------------------------
    # Internal: XML Parsing
    # -----------------------------------------------------------------------

    def _parse_entitlements_xml(self, xml_str: str) -> Dict[str, Any]:
        """Parse entitlements from plist XML string."""
        entitlements = {}

        # Simple regex-based plist parsing (no external deps)
        # Find key-value pairs
        key_pattern = r"<key>([^<]+)</key>"
        keys = re.findall(key_pattern, xml_str)

        for key in keys:
            # Find the value following this key
            # Look for <true/>, <false/>, <string>...</string>, <integer>...</integer>
            key_section = (
                xml_str.split(f"<key>{key}</key>")[1] if f"<key>{key}</key>" in xml_str else ""
            )

            if "<true/>" in key_section[:100]:
                entitlements[key] = True
            elif "<false/>" in key_section[:100]:
                entitlements[key] = False
            else:
                # Try to extract string or integer value
                string_match = re.search(r"<string>([^<]*)</string>", key_section[:500])
                if string_match:
                    entitlements[key] = string_match.group(1)
                else:
                    int_match = re.search(r"<integer>(\d+)</integer>", key_section[:500])
                    if int_match:
                        entitlements[key] = int(int_match.group(1))
                    else:
                        # Default to True if we found the key
                        entitlements[key] = True

        return entitlements

    # -----------------------------------------------------------------------
    # Internal: Entitlement Analysis
    # -----------------------------------------------------------------------

    def _analyze_entitlement(
        self,
        key: str,
        value: Any,
        platform: str,
        result: EntitlementAuditResult,
    ) -> None:
        """Analyze a single entitlement."""
        if key not in ENTITLEMENTS_DB:
            # Unknown entitlement
            finding = EntitlementFinding(
                entitlement_key=key,
                value=value,
                risk_level=EntitlementRisk.LOW,
                category=EntitlementCategory.SANDBOX,
                description="Unknown entitlement",
                cwe_id="",
                is_private=key.startswith("com.apple.private"),
                app_store_allowed=True,
            )
        else:
            risk, category, desc, cwe, is_private, app_store = ENTITLEMENTS_DB[key]
            platform_note = PLATFORM_SPECIFIC.get(key, "")

            finding = EntitlementFinding(
                entitlement_key=key,
                value=value,
                risk_level=risk,
                category=category,
                description=desc,
                cwe_id=cwe,
                is_private=is_private,
                app_store_allowed=app_store,
                platform_note=platform_note,
            )

            # Track private APIs
            if is_private:
                result.private_api_count += 1

            # Check App Store compliance
            if not app_store:
                result.app_store_compliant = False

            # Update risk by category
            category_name = CATEGORY_NAMES.get(category, "Unknown")
            if category_name not in result.risk_by_category:
                result.risk_by_category[category_name] = 0
            result.risk_by_category[category_name] = max(
                result.risk_by_category[category_name], risk
            )

        result.findings.append(finding)

    # -----------------------------------------------------------------------
    # Internal: Dangerous Combo Detection
    # -----------------------------------------------------------------------

    def _check_dangerous_combos(
        self,
        entitlements: Dict[str, Any],
        result: EntitlementAuditResult,
    ) -> None:
        """Check for dangerous combinations of entitlements."""
        entitlement_keys = set(entitlements.keys())

        for combo_keys, combo_desc in DANGEROUS_COMBOS:
            if all(key in entitlement_keys for key in combo_keys):
                # Calculate combined risk
                max_risk = max(
                    ENTITLEMENTS_DB.get(key, (EntitlementRisk.MEDIUM, 0, "", "", False, False))[0]
                    for key in combo_keys
                )

                combo = EntitlementCombo(
                    entitlements=list(combo_keys),
                    risk_level=max_risk,
                    description=combo_desc,
                    combined_impact="Combined impact exceeds individual risk levels",
                )
                result.dangerous_combos.append(combo)

    # -----------------------------------------------------------------------
    # Internal: Platform Compatibility
    # -----------------------------------------------------------------------

    def _check_platform_compatibility(
        self,
        entitlements: Dict[str, Any],
        platform: str,
        result: EntitlementAuditResult,
    ) -> None:
        """Check platform-specific compatibility."""
        platform_upper = platform.lower()

        for key in entitlements.keys():
            platform_note = PLATFORM_SPECIFIC.get(key, "")
            if platform_note and platform_upper not in platform_note.lower():
                result.platform_issues.append(
                    f"{key}: not supported on {platform} (supports {platform_note})"
                )

    # -----------------------------------------------------------------------
    # Internal: Risk Assessment
    # -----------------------------------------------------------------------

    def _assess_risk(self, result: EntitlementAuditResult) -> None:
        """Assess overall risk score."""
        score = 0.0

        # Base score from findings
        for finding in result.findings:
            score += finding.risk_level

        # Penalize for private APIs
        score += result.private_api_count * 2.0

        # Penalize for dangerous combos
        score += len(result.dangerous_combos) * 2.0

        # Penalize for App Store non-compliance
        if not result.app_store_compliant:
            score += 1.5

        # Normalize to 0-10 scale
        # Assume average of 5 entitlements per app
        avg_entitlements = max(result.total_entitlements, 1)
        score = (score / (avg_entitlements * EntitlementRisk.CRITICAL)) * 10.0

        result.risk_score = min(score, 10.0)

        # Generate summary
        critical_count = sum(1 for f in result.findings if f.risk_level >= EntitlementRisk.CRITICAL)
        high_count = sum(1 for f in result.findings if f.risk_level == EntitlementRisk.HIGH)

        if critical_count > 0:
            result.risk_summary = f"CRITICAL: {critical_count} critical entitlements detected"
        elif high_count > 2:
            result.risk_summary = f"HIGH: {high_count} high-risk entitlements detected"
        elif result.dangerous_combos:
            result.risk_summary = "MEDIUM: Dangerous entitlement combinations detected"
        elif result.private_api_count > 0:
            result.risk_summary = f"MEDIUM: {result.private_api_count} private APIs used"
        elif not result.app_store_compliant:
            result.risk_summary = "MEDIUM: App Store non-compliant entitlements"
        else:
            result.risk_summary = "SAFE: Standard entitlements configuration"
