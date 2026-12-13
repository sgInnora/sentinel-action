#!/usr/bin/env python3
"""
Universal Links & Deep Links Security Analyzer (M42: D14 链接安全)

纯Python实现的iOS/macOS应用链接处理安全审计引擎。
分析Universal Links, Deep Links和App Links的安全配置。

支持:
- Universal Links (AASA文件)检测
- Deep Links安全性分析
- URL Scheme冲突检测
- 链接劫持风险识别
- 开放重定向风险检测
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


class LinkRisk(Enum):
    """链接风险等级。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class LinkType(Enum):
    """链接类型。"""

    UNIVERSAL_LINK = "universal_link"
    DEEP_LINK = "deep_link"
    APP_LINK = "app_link"
    URL_SCHEME = "url_scheme"
    CUSTOM_SCHEME = "custom_scheme"


# ---------------------------------------------------------------------------
# Universal Links Constants
# ---------------------------------------------------------------------------

AASA_RELATED_PATTERNS = [
    "apple-app-site-association",
    "/.well-known/apple-app-site-association",
    "applinks:",
    "webcredentials:",
    "activitycontinuation:",
]

AASA_VALIDATION_PATTERNS = {
    "apple-app-site-association": "AASA file path",
    "applinks": "App links configuration",
    "webcredentials": "Web credentials configuration",
    "activitycontinuation": "Activity continuation",
    "apps": "Associated apps array",
}

DEEP_LINK_PATTERNS = {
    "scheme://": "Custom URL scheme",
    "deeplink": "Deep link reference",
    "openURL": "URL opening",
    "canOpenURL": "URL capability check",
    "handleDeepLink": "Deep link handler",
    "URLScheme": "URL scheme definition",
}

URL_SCHEME_PATTERNS = [
    "myapp://",
    "customapp://",
    "http://",
    "https://",
    "tel://",
    "mailto:",
]

WILDCARD_PATTERNS = [
    "*.",
    "wildcardDomain",
    "*.example.com",
]

OPEN_REDIRECT_PATTERNS = {
    "redirect": LinkRisk.HIGH,
    "redirectUrl": LinkRisk.HIGH,
    "returnUrl": LinkRisk.MEDIUM,
    "goBack": LinkRisk.MEDIUM,
    "openExternalURL": LinkRisk.HIGH,
    "UIApplication.shared.open": LinkRisk.MEDIUM,
}

HIJACK_PATTERNS = [
    "com.facebook",
    "com.twitter",
    "com.apple",
    "com.google",
    "com.amazon",
]

# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class UniversalLink:
    """Universal Link定义。"""

    domain: str
    path_pattern: str = ""
    is_validated: bool = False
    aasa_configured: bool = False
    risk_level: str = "medium"


@dataclass
class UniversalLinksResult:
    """链接安全分析结果。"""

    links: List[UniversalLink] = field(default_factory=list)
    deep_links: List[str] = field(default_factory=list)
    link_hijack_risks: List[str] = field(default_factory=list)
    missing_validation: List[str] = field(default_factory=list)
    open_redirect_risks: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    has_universal_links: bool = False
    has_deep_links: bool = False
    has_aasa_config: bool = False
    aasa_properly_validated: bool = False
    url_schemes: List[str] = field(default_factory=list)
    wildcard_paths: List[str] = field(default_factory=list)
    url_scheme_collisions: List[str] = field(default_factory=list)
    missing_path_validation: bool = False
    has_open_redirects: bool = False
    risk_score: float = 0.0
    risk_level: str = "low"


# ---------------------------------------------------------------------------
# Universal Links Analyzer
# ---------------------------------------------------------------------------


class UniversalLinksAnalyzer:
    """iOS/macOS链接安全审计引擎。"""

    def __init__(self) -> None:
        """Initialize universal links analyzer."""
        self.logger = logging.getLogger(__name__)
        self.logger.debug("UniversalLinksAnalyzer initialized")

    def analyze(
        self,
        strings: List[str],
        entitlements: Optional[Dict[str, Any]] = None,
        info_plist: Optional[Dict[str, Any]] = None,
    ) -> UniversalLinksResult:
        """
        分析链接处理的安全性。

        Args:
            strings: 字符串列表
            entitlements: 权限字典
            info_plist: Info.plist内容

        Returns:
            UniversalLinksResult with comprehensive findings
        """
        if not isinstance(strings, list):
            raise TypeError("strings must be list")

        result = UniversalLinksResult()
        combined = " ".join(strings)

        # 1. Detect Universal Links
        self._detect_universal_links(strings, result)

        # 2. Detect Deep Links
        self._detect_deep_links(strings, result)

        # 3. Check URL Schemes
        self._check_url_schemes(strings, result)

        # 4. Detect AASA configuration
        self._detect_aasa_config(strings, result)

        # 5. Check for path validation
        self._check_path_validation(strings, result)

        # 6. Detect open redirects
        self._detect_open_redirects(strings, result)

        # 7. Check for URL scheme collisions
        self._check_url_scheme_collisions(strings, result)

        # 8. Analyze from entitlements
        if entitlements:
            self._analyze_entitlements(entitlements, result)

        # 9. Identify link hijack risks
        self._identify_hijack_risks(strings, result)

        # 10. Generate recommendations
        self._generate_recommendations(result)

        # 11. Calculate risk score
        self._calculate_risk_score(result)

        self.logger.info(
            f"Universal links analysis complete: universal={result.has_universal_links}, "
            f"deep={result.has_deep_links}, risk_level={result.risk_level}"
        )
        return result

    def _detect_universal_links(self, strings: List[str], result: UniversalLinksResult) -> None:
        """检测Universal Links。"""
        combined = " ".join(strings)

        for pattern in AASA_RELATED_PATTERNS:
            if pattern in combined:
                result.has_universal_links = True
                self.logger.debug(f"Found universal link pattern: {pattern}")
                if "apple-app-site-association" in pattern:
                    result.has_aasa_config = True

    def _detect_deep_links(self, strings: List[str], result: UniversalLinksResult) -> None:
        """检测Deep Links。"""
        combined = " ".join(strings)

        for pattern in DEEP_LINK_PATTERNS.keys():
            if pattern in combined:
                result.has_deep_links = True
                result.deep_links.append(pattern)
                self.logger.debug(f"Found deep link pattern: {pattern}")

    def _check_url_schemes(self, strings: List[str], result: UniversalLinksResult) -> None:
        """检查URL Schemes。"""
        combined = " ".join(strings)

        # Detect custom URL schemes
        custom_scheme_pattern = re.compile(r"([a-z]+)://")
        for s in strings:
            matches = custom_scheme_pattern.findall(s)
            for match in matches:
                if match not in ["http", "https", "tel", "mailto"]:
                    result.url_schemes.append(match)

        # Check for common schemes
        for scheme in ["myapp", "customapp", "appurl"]:
            if scheme in combined:
                result.url_schemes.append(scheme)

    def _detect_aasa_config(self, strings: List[str], result: UniversalLinksResult) -> None:
        """检测AASA配置。"""
        combined = " ".join(strings)

        # Check for AASA validation keywords
        aasa_keywords = ["applinks", "webcredentials", "activitycontinuation"]
        aasa_found = False

        for keyword in aasa_keywords:
            if keyword in combined:
                aasa_found = True
                result.has_aasa_config = True

        # Check if HTTPS is properly configured
        if "https://" in combined and aasa_found:
            result.aasa_properly_validated = True

        if result.has_universal_links and not result.has_aasa_config:
            result.missing_validation.append(
                "Universal Links detected but AASA configuration not found"
            )

    def _check_path_validation(self, strings: List[str], result: UniversalLinksResult) -> None:
        """检查路径验证。"""
        combined = " ".join(strings)

        # Check for wildcard paths
        for wildcard in WILDCARD_PATTERNS:
            if wildcard in combined:
                result.wildcard_paths.append(wildcard)
                result.missing_path_validation = True
                result.missing_validation.append(f"Overly broad path pattern: {wildcard}")

        # Check for path validation functions
        validation_found = any(
            pattern in combined for pattern in ["validate", "check", "regex", "match"]
        )

        if not validation_found and (result.has_universal_links or result.has_deep_links):
            result.missing_path_validation = True
            result.missing_validation.append("No explicit path validation functions detected")

    def _detect_open_redirects(self, strings: List[str], result: UniversalLinksResult) -> None:
        """检测开放重定向。"""
        combined = " ".join(strings)

        for pattern, risk in OPEN_REDIRECT_PATTERNS.items():
            if pattern in combined:
                result.has_open_redirects = True
                result.open_redirect_risks.append(
                    f"Potential open redirect: {pattern} ({risk.value})"
                )
                self.logger.debug(f"Found open redirect pattern: {pattern}")

    def _check_url_scheme_collisions(
        self, strings: List[str], result: UniversalLinksResult
    ) -> None:
        """检查URL Scheme冲突。"""
        combined = " ".join(strings)

        # Check if app uses same scheme as known apps
        for hijack_domain in HIJACK_PATTERNS:
            # Extract scheme from pattern
            scheme = hijack_domain.split(".")[-1]
            if scheme in result.url_schemes:
                result.url_scheme_collisions.append(
                    f"Potential collision with {hijack_domain}: {scheme}://"
                )
                result.link_hijack_risks.append(f"URL scheme may collide with {hijack_domain}")

    def _analyze_entitlements(
        self, entitlements: Dict[str, Any], result: UniversalLinksResult
    ) -> None:
        """从权限分析。"""
        for key, value in entitlements.items():
            # Check for associated domains entitlement
            if "associated-domains" in str(key).lower():
                result.has_universal_links = True
                result.has_aasa_config = True
                self.logger.debug("Found associated-domains entitlement")

    def _identify_hijack_risks(self, strings: List[str], result: UniversalLinksResult) -> None:
        """识别链接劫持风险。"""
        combined = " ".join(strings)

        # Risk 1: Custom schemes without HTTPS validation
        if result.url_schemes and not any("https" in s for s in strings):
            for scheme in result.url_schemes:
                result.link_hijack_risks.append(f"Custom scheme '{scheme}' may be hijackable")

        # Risk 2: Missing AASA with universal links
        if result.has_universal_links and not result.has_aasa_config:
            result.link_hijack_risks.append(
                "Universal Links without AASA configuration: hijacking possible"
            )

        # Risk 3: Wildcard paths
        if result.wildcard_paths:
            result.link_hijack_risks.append("Overly broad wildcard paths may allow hijacking")

        # Risk 4: No path validation
        if result.missing_path_validation and result.has_deep_links:
            result.link_hijack_risks.append(
                "Deep Links without path validation: potential hijacking"
            )

    def _generate_recommendations(self, result: UniversalLinksResult) -> None:
        """生成建议。"""

        if not result.has_universal_links:
            result.recommendations.append("Implement Universal Links for seamless deep linking")

        if not result.has_aasa_config:
            result.recommendations.append(
                "Configure apple-app-site-association file at /.well-known/"
            )

        if not result.aasa_properly_validated:
            result.recommendations.append(
                "Ensure AASA file is served over HTTPS with proper JSON format"
            )

        if result.missing_path_validation:
            result.recommendations.append("Implement strict path validation for all deep links")

        if result.has_open_redirects:
            result.recommendations.append("Remove or properly validate open redirect patterns")

        if result.url_scheme_collisions:
            result.recommendations.append("Use unique URL schemes to avoid collisions")

        if result.wildcard_paths:
            result.recommendations.append("Replace wildcard paths with specific path patterns")

    def _calculate_risk_score(self, result: UniversalLinksResult) -> None:
        """计算风险分数。"""
        score = 0.0

        # No universal links
        if not result.has_universal_links:
            score += 2.0

        # No AASA config
        if result.has_universal_links and not result.has_aasa_config:
            score += 2.5

        # AASA not properly validated
        if result.has_aasa_config and not result.aasa_properly_validated:
            score += 1.5

        # Missing path validation
        if result.missing_path_validation:
            score += 2.0

        # Wildcard paths
        score += len(result.wildcard_paths) * 1.0

        # Open redirects
        if result.has_open_redirects:
            score += 2.0

        # URL scheme collisions
        score += len(result.url_scheme_collisions) * 1.5

        # Link hijack risks
        score += min(len(result.link_hijack_risks) * 0.5, 2.0)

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

    def get_summary(self, result: UniversalLinksResult) -> Dict[str, Any]:
        """获取分析摘要。"""
        return {
            "has_universal_links": result.has_universal_links,
            "has_deep_links": result.has_deep_links,
            "has_aasa_config": result.has_aasa_config,
            "aasa_properly_validated": result.aasa_properly_validated,
            "url_schemes": result.url_schemes,
            "deep_links": result.deep_links,
            "wildcard_paths": result.wildcard_paths,
            "link_hijack_risks": result.link_hijack_risks,
            "missing_validation": result.missing_validation,
            "open_redirect_risks": result.open_redirect_risks,
            "url_scheme_collisions": result.url_scheme_collisions,
            "missing_path_validation": result.missing_path_validation,
            "has_open_redirects": result.has_open_redirects,
            "risk_score": round(result.risk_score, 1),
            "risk_level": result.risk_level,
            "recommendations": result.recommendations,
        }
