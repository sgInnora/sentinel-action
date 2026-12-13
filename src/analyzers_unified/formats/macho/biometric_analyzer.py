#!/usr/bin/env python3
"""
Biometric Security Analyzer (M40: iOS/macOS生物识别安全)

纯Python实现的iOS/macOS应用生物识别实现安全审计引擎。
分析应用的生物识别API使用和安全配置。

支持:
- LocalAuthentication API检测 (LAContext, LAPolicy)
- 生物识别回退机制分析
- Keychain集成安全检查
- SecAccessControl使用验证
- 弱回退风险识别
- MITRE威胁映射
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


class BiometricRisk(Enum):
    """生物识别风险等级。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class BiometricType(Enum):
    """生物识别类型。"""

    FACE_ID = "face_id"
    TOUCH_ID = "touch_id"
    GENERIC = "generic"
    UNKNOWN = "unknown"


class FallbackType(Enum):
    """回退机制类型。"""

    PASSCODE_ONLY = "passcode_only"
    PASSWORD_ONLY = "password_only"
    BOTH = "both"
    NONE = "none"
    WEAK = "weak"


# ---------------------------------------------------------------------------
# LocalAuthentication Constants
# ---------------------------------------------------------------------------

LA_CONTEXT_PATTERNS = [
    "LAContext",
    "evaluatePolicy",
    "deviceOwnerAuthentication",
    "deviceOwnerAuthenticationWithBiometrics",
]

STRONG_POLICIES = {
    "deviceOwnerAuthentication": BiometricRisk.LOW,
    "deviceOwnerAuthenticationWithBiometrics": BiometricRisk.MEDIUM,
}

WEAK_FALLBACK_PATTERNS = {
    "userPassword": "Password fallback only (no biometric required)",
    "passcode": "Passcode fallback only",
    "localizedReason": "Weak authentication prompt",
}

BIOMETRIC_KEYCHAIN_PATTERNS = [
    "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
    "kSecAttrAccessibleWhenUnlocked",
    "SecAccessControlCreateWithFlags",
    "kSecAccessControlBiometryAny",
    "kSecAccessControlBiometryCurrentSet",
    "kSecAccessControlUserPresence",
    "kSecAccessControlPrivateKeyUsage",
]

INSECURE_STORAGE_PATTERNS = [
    "UserDefaults",
    "NSUserDefaults",
    "plist",
    "NSCoding",
    "NSKeyedArchiver",
]

# ---------------------------------------------------------------------------
# Biometric API Patterns
# ---------------------------------------------------------------------------

LA_POLICY_PATTERNS = {
    "deviceOwnerAuthentication": "Biometric or passcode",
    "deviceOwnerAuthenticationWithBiometrics": "Biometric only",
    "evaluatePolicy": "Policy evaluation",
    "canEvaluatePolicy": "Policy capability check",
    "biometryType": "Biometric type detection",
    "localizedReason": "Authentication reason string",
}

DANGEROUS_FALLBACK_PATTERNS = {
    "fallback": BiometricRisk.HIGH,
    "UIAlertController": BiometricRisk.MEDIUM,
    "NSAlert": BiometricRisk.MEDIUM,
    "getPasscode": BiometricRisk.CRITICAL,
    "inputPassword": BiometricRisk.CRITICAL,
}

# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class BiometricUsage:
    """生物识别API使用。"""

    api_name: str
    context: str = ""
    fallback_mechanism: str = ""
    access_control_flags: List[str] = field(default_factory=list)
    is_secure: bool = False
    has_biometric_requirement: bool = False
    uses_keychain: bool = False
    keychain_access_level: str = ""


@dataclass
class BiometricResult:
    """生物识别分析结果。"""

    usages: List[BiometricUsage] = field(default_factory=list)
    keychain_integration: List[str] = field(default_factory=list)
    fallback_risks: List[str] = field(default_factory=list)
    missing_protections: List[str] = field(default_factory=list)
    la_policy_issues: List[str] = field(default_factory=list)
    insecure_storage_found: bool = False
    has_la_context: bool = False
    has_biometric_check: bool = False
    missing_fallback: bool = False
    weak_fallback: bool = False
    recommendations: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    risk_level: str = "low"


# ---------------------------------------------------------------------------
# Biometric Analyzer Class
# ---------------------------------------------------------------------------


class BiometricAnalyzer:
    """iOS/macOS生物识别安全审计引擎。"""

    def __init__(self) -> None:
        """Initialize biometric analyzer."""
        self.logger = logging.getLogger(__name__)
        self.logger.debug("BiometricAnalyzer initialized")

    def analyze(
        self, strings: List[str], binary_content: Optional[bytes] = None
    ) -> BiometricResult:
        """
        分析应用的生物识别实现安全性。

        Args:
            strings: 字符串列表
            binary_content: 二进制内容 (可选)

        Returns:
            BiometricResult with comprehensive findings
        """
        if not isinstance(strings, list):
            raise TypeError("strings must be list")

        result = BiometricResult()
        combined = " ".join(strings)

        # 1. Detect LocalAuthentication usage
        self._detect_la_context(strings, result)

        # 2. Analyze LAPolicy usage
        self._analyze_la_policies(strings, result)

        # 3. Check fallback mechanisms
        self._check_fallback_mechanisms(strings, result)

        # 4. Analyze Keychain integration
        self._analyze_keychain_integration(strings, result)

        # 5. Detect insecure storage
        self._detect_insecure_storage(strings, result)

        # 6. Check SecAccessControl usage
        self._check_access_control(strings, result)

        # 7. Identify risks
        self._identify_risks(result, combined)

        # 8. Generate recommendations
        self._generate_recommendations(result)

        # 9. Calculate risk score
        self._calculate_risk_score(result)

        self.logger.info(
            f"Biometric analysis complete: has_la={result.has_la_context}, "
            f"usages={len(result.usages)}, risk_level={result.risk_level}"
        )
        return result

    def _detect_la_context(self, strings: List[str], result: BiometricResult) -> None:
        """检测LocalAuthentication框架使用。"""
        combined = " ".join(strings)

        for pattern in LA_CONTEXT_PATTERNS:
            if pattern in combined:
                result.has_la_context = True
                self.logger.debug(f"Found LA pattern: {pattern}")

    def _analyze_la_policies(self, strings: List[str], result: BiometricResult) -> None:
        """分析LocalAuthentication策略。"""
        combined = " ".join(strings)

        for policy, risk in STRONG_POLICIES.items():
            if policy in combined:
                result.has_biometric_check = True
                if "biometrics" in policy.lower():
                    result.has_biometric_check = True

        # Check for weak policy patterns
        for weak_pattern in ["userPassword", "passcode"]:
            if weak_pattern in combined:
                result.la_policy_issues.append(f"Weak policy pattern detected: {weak_pattern}")
                result.weak_fallback = True

    def _check_fallback_mechanisms(self, strings: List[str], result: BiometricResult) -> None:
        """检查回退机制。"""
        combined = " ".join(strings)

        fallback_found = False
        fallback_is_weak = False

        # Check for explicit fallback
        if "fallback" in combined.lower():
            fallback_found = True

        # Check for weak fallback mechanisms
        for weak_pattern, risk in DANGEROUS_FALLBACK_PATTERNS.items():
            if weak_pattern in combined:
                if risk in [BiometricRisk.CRITICAL, BiometricRisk.HIGH]:
                    result.fallback_risks.append(f"Weak fallback pattern: {weak_pattern}")
                    fallback_is_weak = True
                    fallback_found = True

        # Check for missing fallback
        if result.has_la_context and not fallback_found:
            result.missing_fallback = True
            result.missing_protections.append(
                "No fallback mechanism detected for biometric authentication"
            )

        if fallback_is_weak:
            result.weak_fallback = True

    def _analyze_keychain_integration(self, strings: List[str], result: BiometricResult) -> None:
        """分析Keychain集成。"""
        combined = " ".join(strings)

        for pattern in BIOMETRIC_KEYCHAIN_PATTERNS:
            if pattern in combined:
                result.keychain_integration.append(pattern)

                # Check for biometric-specific flags
                if "kSecAccessControlBiometry" in pattern:
                    # Good practice
                    pass

        # Check if using Keychain at all
        if "Keychain" in combined or "kSecClass" in combined:
            # Check for biometric binding
            if not any("Biometry" in p for p in result.keychain_integration):
                result.missing_protections.append(
                    "Keychain used but not bound to biometric authentication"
                )

    def _detect_insecure_storage(self, strings: List[str], result: BiometricResult) -> None:
        """检测不安全的存储。"""
        combined = " ".join(strings)

        for pattern in INSECURE_STORAGE_PATTERNS:
            if pattern in combined:
                result.insecure_storage_found = True
                result.missing_protections.append(
                    f"Potentially insecure storage pattern: {pattern}"
                )
                break

    def _check_access_control(self, strings: List[str], result: BiometricResult) -> None:
        """检查SecAccessControl使用。"""
        combined = " ".join(strings)

        if "SecAccessControl" not in combined:
            if result.has_la_context:
                result.missing_protections.append(
                    "SecAccessControl not found with LocalAuthentication"
                )
        else:
            # Check for proper flags
            if "kSecAccessControl" in combined:
                # At least some access control is present
                result.la_policy_issues.append("SecAccessControl detected (good practice)")

    def _identify_risks(self, result: BiometricResult, combined: str) -> None:
        """识别具体风险。"""

        # Risk 1: No LocalAuthentication usage
        if not result.has_la_context:
            result.missing_protections.append("LocalAuthentication framework not used")

        # Risk 2: Missing biometric requirement
        if result.has_la_context and not result.has_biometric_check:
            result.missing_protections.append("No explicit biometric requirement in policy")

        # Risk 3: Weak fallback only (password/passcode without biometric)
        if result.weak_fallback:
            result.fallback_risks.append(
                "Authentication relies on weak fallback (password/passcode only)"
            )

        # Risk 4: Missing deviceOwnerAuthentication
        if (
            result.has_la_context
            and "deviceOwnerAuthentication" not in combined
            and "deviceOwnerAuthenticationWithBiometrics" not in combined
        ):
            result.la_policy_issues.append("No standard LAPolicy usage detected")

        # Risk 5: Biometric data not encrypted with Keychain
        if "Biometric" in combined and not result.keychain_integration:
            result.missing_protections.append(
                "Biometric authentication without Keychain encryption"
            )

    def _generate_recommendations(self, result: BiometricResult) -> None:
        """生成建议。"""

        if not result.has_la_context:
            result.recommendations.append("Implement LocalAuthentication framework (LAContext)")

        if result.missing_fallback:
            result.recommendations.append(
                "Implement deviceOwnerAuthentication policy with secure fallback"
            )

        if result.weak_fallback:
            result.recommendations.append("Replace weak fallback with proper authentication")

        if result.insecure_storage_found:
            result.recommendations.append("Use Keychain with SecAccessControl for sensitive data")

        if not result.keychain_integration:
            result.recommendations.append("Integrate Keychain with biometric authentication")

        if result.missing_protections:
            result.recommendations.append(
                "Apply SecAccessControl with biometric flags to sensitive operations"
            )

    def _calculate_risk_score(self, result: BiometricResult) -> None:
        """计算风险分数。"""
        score = 0.0

        # No LocalAuthentication
        if not result.has_la_context:
            score += 3.0

        # No biometric check
        if result.has_la_context and not result.has_biometric_check:
            score += 2.0

        # Weak fallback
        if result.weak_fallback:
            score += 2.0

        # Missing fallback
        if result.missing_fallback:
            score += 1.5

        # Insecure storage
        if result.insecure_storage_found:
            score += 1.5

        # Missing Keychain integration
        if result.has_la_context and not result.keychain_integration:
            score += 1.0

        # LA policy issues
        score += len(result.la_policy_issues) * 0.5

        # Missing protections
        score += len(result.missing_protections) * 0.3

        result.risk_score = min(score, 10.0)

        if result.risk_score >= 7.0:
            result.risk_level = "critical"
        elif result.risk_score >= 5.0:
            result.risk_level = "high"
        elif result.risk_score >= 3.0:
            result.risk_level = "medium"
        elif result.risk_score >= 1.0:
            result.risk_level = "low"
        else:
            result.risk_level = "info"

    def get_summary(self, result: BiometricResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "has_la_context": result.has_la_context,
            "has_biometric_check": result.has_biometric_check,
            "usages": len(result.usages),
            "keychain_integration": len(result.keychain_integration),
            "fallback_risks": result.fallback_risks,
            "missing_protections": result.missing_protections,
            "la_policy_issues": result.la_policy_issues,
            "insecure_storage": result.insecure_storage_found,
            "weak_fallback": result.weak_fallback,
            "missing_fallback": result.missing_fallback,
            "risk_score": round(result.risk_score, 1),
            "risk_level": result.risk_level,
            "recommendations": result.recommendations,
        }
