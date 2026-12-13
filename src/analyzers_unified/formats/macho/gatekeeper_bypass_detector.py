#!/usr/bin/env python3
"""
Gatekeeper Bypass Detector (M74: D14 macOS Gatekeeper绕过检测)

纯Python实现的macOS Gatekeeper安全绕过检测引擎。
检测XProtect, Notarization和代码签名绕过技术。

支持:
- 隔离属性移除检测 (xattr -d com.apple.quarantine)
- 公证缺失检测 (Notarization bypass)
- Translocation绕过技术检测
- 特殊文件类型绕过 (.dmg/.iso)
- Electron/JXA滥用检测
- 代码签名绕过技术检测
- MITRE威胁映射 (T1548.004)
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class GatekeeperRisk(Enum):
    """Gatekeeper绕过风险等级。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class BypassTechnique(Enum):
    """绕过技术类型。"""

    QUARANTINE_REMOVAL = "quarantine_removal"
    TRANSLOCATION_BYPASS = "translocation_bypass"
    NOTARIZATION_BYPASS = "notarization_bypass"
    CODESIGN_BYPASS = "codesign_bypass"
    SPECIAL_FILE_TYPE = "special_file_type"
    ELECTRON_ABUSE = "electron_abuse"
    JXA_ABUSE = "jxa_abuse"
    SCRIPT_EXECUTION = "script_execution"


# ---------------------------------------------------------------------------
# Quarantine & Notarization Constants
# ---------------------------------------------------------------------------

QUARANTINE_PATTERNS = {
    "xattr -d": "Quarantine attribute removal",
    "com.apple.quarantine": "Quarantine attribute",
    "removeAttribute": "Attribute removal method",
    "LSQuarantine": "Quarantine data removal",
    "removeQuarantine": "Explicit quarantine removal",
}

NOTARIZATION_BYPASS_PATTERNS = {
    "stapler": "Notarization stapling tool",
    "Developer ID": "Developer signing",
    "staple": "Ticket stapling",
    "notarization_bypass": "Explicit bypass indicator",
    "skip_notarization": "Skip notarization flag",
}

TRANSLOCATION_PATTERNS = {
    "translocation": "App Translocation",
    "/var/folders/": "Translocation cache directory",
    "translocated_app": "Translocated app marker",
    "bypass_translocation": "Translocation bypass",
    "disable_translocation": "Disable translocation",
}

CODESIGN_BYPASS_PATTERNS = {
    "codesign --remove-signature": "Code signature removal",
    "--force": "Force code signing",
    "--deep": "Deep code signing",
    "Ad-Hoc": "Ad-hoc signing",
    "invalid_signature": "Invalid signature acceptance",
}

SPECIAL_FILE_TYPES = {
    ".dmg": "Disk image (mount bypasses verification)",
    ".iso": "ISO image (mount bypasses verification)",
    ".pkg": "Package installer (runs with elevated privileges)",
    ".mpkg": "Meta-package (runs with elevated privileges)",
    ".tar": "Tar archive (extraction bypasses verification)",
    ".zip": "Zip archive (extraction bypasses verification)",
}

ELECTRON_ABUSE_PATTERNS = {
    "electron": "Electron framework",
    "node_modules": "Node.js modules (may contain native code)",
    "require": "Node.js require",
    "child_process": "Child process execution",
    "spawn": "Process spawning",
    "exec": "Command execution",
    "eval": "Code evaluation",
}

JXA_ABUSE_PATTERNS = {
    "JXA": "JavaScript for Automation",
    "AppleScript": "AppleScript (automation abuse)",
    "do shell script": "Shell script execution",
    "osascript": "OSA script runner",
    "RunProcess": "Process runner",
}

SIGNATURE_PATTERNS = {
    "codesign": "Code signing tool",
    "SecCodeCheckValidity": "Code validation check",
    "SecStaticCodeCreateWithPath": "Static code object",
    "CSTypeRef": "Code signing type",
}

# ---------------------------------------------------------------------------
# Dangerous APIs & Patterns
# ---------------------------------------------------------------------------

DANGEROUS_APIS = [
    "system()",
    "popen()",
    "fork()",
    "execve()",
    "dlopen()",
    "dlsym()",
    "asm()",
    "NSTask",
    "Process",
]

FILE_PERMISSION_PATTERNS = [
    "chmod 777",
    "chmod +x",
    "chmod u+s",  # Setuid
    "setgid",  # Setgid
    "sticky",  # Sticky bit
]

# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class GatekeeperBypass:
    """Gatekeeper绕过技术。"""

    technique: str
    evidence: str
    cve_id: str = ""
    severity: str = ""
    description: str = ""


@dataclass
class GatekeeperResult:
    """Gatekeeper检测结果。"""

    bypasses: List[GatekeeperBypass] = field(default_factory=list)
    quarantine_evasion: List[str] = field(default_factory=list)
    notarization_status: str = "unknown"
    code_signing_issues: List[str] = field(default_factory=list)
    entitlement_risks: List[str] = field(default_factory=list)
    has_quarantine_bypass: bool = False
    has_translocation_bypass: bool = False
    has_notarization_bypass: bool = False
    has_codesign_bypass: bool = False
    uses_special_files: List[str] = field(default_factory=list)
    uses_electron: bool = False
    uses_jxa: bool = False
    uses_dangerous_apis: List[str] = field(default_factory=list)
    suspicious_permissions: List[str] = field(default_factory=list)
    total_risk_score: float = 0.0
    risk_level: str = "low"
    mitre_techniques: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Gatekeeper Bypass Detector
# ---------------------------------------------------------------------------


class GatekeeperBypassDetector:
    """macOS Gatekeeper绕过检测引擎。"""

    def __init__(self) -> None:
        """Initialize Gatekeeper bypass detector."""
        self.logger = logging.getLogger(__name__)
        self.logger.debug("GatekeeperBypassDetector initialized")

    def analyze(
        self,
        strings: List[str],
        binary_content: Optional[bytes] = None,
        entitlements: Optional[Dict[str, Any]] = None,
    ) -> GatekeeperResult:
        """
        检测Gatekeeper绕过技术。

        Args:
            strings: 字符串列表
            binary_content: 二进制内容 (可选)
            entitlements: 权限字典 (可选)

        Returns:
            GatekeeperResult with comprehensive findings
        """
        if not isinstance(strings, list):
            raise TypeError("strings must be list")

        result = GatekeeperResult()
        combined = " ".join(strings)

        # 1. Detect quarantine attribute removal
        self._detect_quarantine_bypass(strings, result)

        # 2. Detect notarization bypass
        self._detect_notarization_bypass(strings, result)

        # 3. Detect translocation bypass
        self._detect_translocation_bypass(strings, result)

        # 4. Detect code signing bypass
        self._detect_codesign_bypass(strings, result)

        # 5. Check for special file types
        self._check_special_files(strings, result)

        # 6. Detect Electron abuse
        self._detect_electron_abuse(strings, result)

        # 7. Detect JXA abuse
        self._detect_jxa_abuse(strings, result)

        # 8. Check for dangerous APIs
        self._check_dangerous_apis(strings, result)

        # 9. Check for permission escalation
        self._check_permissions(strings, result)

        # 10. Analyze entitlements
        if entitlements:
            self._analyze_entitlements(entitlements, result)

        # 11. Assess risk
        self._assess_risk(result)

        # 12. Generate recommendations
        self._generate_recommendations(result)

        # 13. Map MITRE techniques
        self._map_mitre_techniques(result)

        self.logger.info(
            f"Gatekeeper bypass detection complete: bypasses={len(result.bypasses)}, "
            f"risk_level={result.risk_level}"
        )
        return result

    def _detect_quarantine_bypass(self, strings: List[str], result: GatekeeperResult) -> None:
        """检测隔离属性绕过。"""
        combined = " ".join(strings)

        for pattern, description in QUARANTINE_PATTERNS.items():
            if pattern in combined:
                result.has_quarantine_bypass = True
                result.quarantine_evasion.append(description)

                bypass = GatekeeperBypass(
                    technique="quarantine_removal",
                    evidence=pattern,
                    severity="HIGH",
                    description=description,
                )
                result.bypasses.append(bypass)
                self.logger.warning(f"Found quarantine bypass pattern: {pattern}")

    def _detect_notarization_bypass(self, strings: List[str], result: GatekeeperResult) -> None:
        """检测公证绕过。"""
        combined = " ".join(strings)

        # Check for notarization bypass indicators
        bypass_indicators = [
            "skip_notarization",
            "bypass_notarization",
            "notarization_disabled",
        ]

        for indicator in bypass_indicators:
            if indicator in combined:
                result.has_notarization_bypass = True
                result.notarization_status = "bypassed"

                bypass = GatekeeperBypass(
                    technique="notarization_bypass",
                    evidence=indicator,
                    severity="CRITICAL",
                    description="Notarization validation bypassed",
                )
                result.bypasses.append(bypass)
                self.logger.warning(f"Found notarization bypass: {indicator}")

        # Check if stapler tools are used for bypass
        if "stapler" in combined and "notarization_bypass" not in combined:
            # Legitimate use of stapler - check context
            if "remove" in combined or "delete" in combined:
                result.has_notarization_bypass = True
                result.notarization_status = "potentially_bypassed"

    def _detect_translocation_bypass(self, strings: List[str], result: GatekeeperResult) -> None:
        """检测Translocation绕过。"""
        combined = " ".join(strings)

        for pattern, description in TRANSLOCATION_PATTERNS.items():
            if pattern in combined:
                result.has_translocation_bypass = True

                # Check for explicit bypass
                if "bypass" in pattern or "disable" in pattern:
                    bypass = GatekeeperBypass(
                        technique="translocation_bypass",
                        evidence=pattern,
                        severity="HIGH",
                        description=description,
                    )
                    result.bypasses.append(bypass)
                    self.logger.warning(f"Found translocation bypass: {pattern}")

    def _detect_codesign_bypass(self, strings: List[str], result: GatekeeperResult) -> None:
        """检测代码签名绕过。"""
        combined = " ".join(strings)

        for pattern, description in CODESIGN_BYPASS_PATTERNS.items():
            if pattern in combined:
                result.has_codesign_bypass = True
                result.code_signing_issues.append(description)

                if "remove" in pattern or "Ad-Hoc" in pattern:
                    bypass = GatekeeperBypass(
                        technique="codesign_bypass",
                        evidence=pattern,
                        severity="HIGH",
                        description=description,
                    )
                    result.bypasses.append(bypass)
                    self.logger.warning(f"Found code signing bypass: {pattern}")

    def _check_special_files(self, strings: List[str], result: GatekeeperResult) -> None:
        """检查特殊文件类型。"""
        combined = " ".join(strings)

        for file_type, description in SPECIAL_FILE_TYPES.items():
            if file_type in combined:
                result.uses_special_files.append(file_type)

                # Higher risk for installer formats
                if ".pkg" in file_type or ".mpkg" in file_type:
                    bypass = GatekeeperBypass(
                        technique="special_file_type",
                        evidence=file_type,
                        severity="MEDIUM",
                        description=description,
                    )
                    result.bypasses.append(bypass)
                    self.logger.debug(f"Found special file type: {file_type}")

    def _detect_electron_abuse(self, strings: List[str], result: GatekeeperResult) -> None:
        """检测Electron滥用。"""
        combined = " ".join(strings)

        if "electron" in combined.lower():
            result.uses_electron = True

            # Check for dangerous patterns with Electron
            dangerous_patterns = [
                "child_process",
                "exec",
                "spawn",
                "eval",
            ]

            for pattern in dangerous_patterns:
                if pattern in combined:
                    result.entitlement_risks.append(f"Electron with {pattern} (RCE risk)")

                    bypass = GatekeeperBypass(
                        technique="electron_abuse",
                        evidence=pattern,
                        severity="HIGH",
                        description=f"Electron with dangerous API: {pattern}",
                    )
                    result.bypasses.append(bypass)
                    self.logger.warning(f"Found Electron abuse: {pattern}")

    def _detect_jxa_abuse(self, strings: List[str], result: GatekeeperResult) -> None:
        """检测JXA滥用。"""
        combined = " ".join(strings)

        for pattern, description in JXA_ABUSE_PATTERNS.items():
            if pattern in combined:
                result.uses_jxa = True

                # Check for shell script execution
                if "do shell script" in pattern or pattern in ["osascript", "RunProcess"]:
                    bypass = GatekeeperBypass(
                        technique="jxa_abuse",
                        evidence=pattern,
                        severity="HIGH",
                        description=f"JXA/AppleScript execution: {description}",
                    )
                    result.bypasses.append(bypass)
                    self.logger.warning(f"Found JXA abuse: {pattern}")

    def _check_dangerous_apis(self, strings: List[str], result: GatekeeperResult) -> None:
        """检查危险API。"""
        combined = " ".join(strings)

        for api in DANGEROUS_APIS:
            if api in combined:
                result.uses_dangerous_apis.append(api)
                self.logger.debug(f"Found dangerous API: {api}")

    def _check_permissions(self, strings: List[str], result: GatekeeperResult) -> None:
        """检查权限提升。"""
        combined = " ".join(strings)

        for perm_pattern in FILE_PERMISSION_PATTERNS:
            if perm_pattern in combined:
                result.suspicious_permissions.append(perm_pattern)

                if "u+s" in perm_pattern or "setgid" in perm_pattern:
                    result.entitlement_risks.append(
                        f"Potential privilege escalation: {perm_pattern}"
                    )
                    self.logger.warning(f"Found suspicious permission: {perm_pattern}")

    def _analyze_entitlements(self, entitlements: Dict[str, Any], result: GatekeeperResult) -> None:
        """分析权限字典。"""
        for key, value in entitlements.items():
            # Check for dangerous entitlements
            if "com.apple.security.cs" in str(key).lower():
                if "disable" in str(value).lower():
                    result.entitlement_risks.append("Code signing requirements disabled")

    def _assess_risk(self, result: GatekeeperResult) -> None:
        """评估风险。"""
        score = 0.0

        # Quarantine bypass
        if result.has_quarantine_bypass:
            score += 2.0

        # Notarization bypass
        if result.has_notarization_bypass:
            score += 3.0

        # Translocation bypass
        if result.has_translocation_bypass:
            score += 2.0

        # Code signing bypass
        if result.has_codesign_bypass:
            score += 2.5

        # Electron abuse
        if result.uses_electron:
            score += 1.5

        # JXA abuse
        if result.uses_jxa:
            score += 1.5

        # Dangerous APIs
        score += len(result.uses_dangerous_apis) * 0.5

        # Suspicious permissions
        score += len(result.suspicious_permissions) * 1.0

        # Entitlement risks
        score += len(result.entitlement_risks) * 0.8

        result.total_risk_score = min(score, 10.0)

        if result.total_risk_score >= 7.0:
            result.risk_level = "critical"
        elif result.total_risk_score >= 5.0:
            result.risk_level = "high"
        elif result.total_risk_score >= 3.0:
            result.risk_level = "medium"
        elif result.total_risk_score >= 1.0:
            result.risk_level = "low"
        else:
            result.risk_level = "info"

    def _generate_recommendations(self, result: GatekeeperResult) -> None:
        """生成建议。"""

        if result.has_quarantine_bypass:
            result.recommendations.append("Remove xattr-based quarantine attribute manipulation")

        if result.has_notarization_bypass:
            result.recommendations.append("Get application properly notarized by Apple")

        if result.has_translocation_bypass:
            result.recommendations.append(
                "Ensure proper code signing for Translocation bypass prevention"
            )

        if result.has_codesign_bypass:
            result.recommendations.append("Use proper Developer ID signing, not Ad-Hoc signing")

        if result.uses_electron:
            result.recommendations.append(
                "Disable dangerous Node.js APIs (child_process, eval) in Electron"
            )

        if result.uses_jxa:
            result.recommendations.append(
                "Minimize AppleScript/JXA usage and restrict shell script execution"
            )

        if result.uses_dangerous_apis:
            result.recommendations.append(
                f"Replace dangerous APIs: {', '.join(result.uses_dangerous_apis)}"
            )

        if result.suspicious_permissions:
            result.recommendations.append(
                "Remove setuid/setgid bits and unnecessary file permissions"
            )

    def _map_mitre_techniques(self, result: GatekeeperResult) -> None:
        """映射MITRE技术。"""
        result.mitre_techniques.append("T1548.004")  # Abuse Elevation Control Mechanism

        if result.has_quarantine_bypass:
            result.mitre_techniques.append("T1564.009")  # Hide Artifacts - Hidden File System

        if result.uses_jxa or result.uses_electron:
            result.mitre_techniques.append("T1059.002")  # Command and Scripting Interpreter

        if result.uses_dangerous_apis:
            result.mitre_techniques.append("T1203")  # Exploitation for Client Execution

    def get_summary(self, result: GatekeeperResult) -> Dict[str, Any]:
        """获取检测摘要。"""
        return {
            "bypasses": len(result.bypasses),
            "quarantine_evasion": result.quarantine_evasion,
            "notarization_status": result.notarization_status,
            "code_signing_issues": result.code_signing_issues,
            "entitlement_risks": result.entitlement_risks,
            "has_quarantine_bypass": result.has_quarantine_bypass,
            "has_translocation_bypass": result.has_translocation_bypass,
            "has_notarization_bypass": result.has_notarization_bypass,
            "has_codesign_bypass": result.has_codesign_bypass,
            "uses_special_files": result.uses_special_files,
            "uses_electron": result.uses_electron,
            "uses_jxa": result.uses_jxa,
            "dangerous_apis": result.uses_dangerous_apis,
            "suspicious_permissions": result.suspicious_permissions,
            "risk_score": round(result.total_risk_score, 1),
            "risk_level": result.risk_level,
            "mitre_techniques": result.mitre_techniques,
            "recommendations": result.recommendations,
        }
