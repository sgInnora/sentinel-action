#!/usr/bin/env python3
"""
XcodeGhost & IDE Supply Chain Attack Detector (M71: D14 IDE供应链攻击检测)

纯Python实现的XcodeGhost及类似IDE供应链攻击检测引擎。
检测Xcode编译时恶意代码注入、恶意SDK和C&C通信。

支持:
- XcodeGhost特征检测 (init.icloud-analysis.com等)
- 恶意CoreServices框架检测
- 异常UIApplication子类检测
- 数据窃取API模式检测
- 已知恶意SDK签名检测
- MITRE威胁映射 (T1195.001 - Supply Chain Compromise)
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


class SupplyChainRisk(Enum):
    """供应链风险等级。"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AttackType(Enum):
    """攻击类型。"""

    XCODE_GHOST = "xcode_ghost"
    MALICIOUS_FRAMEWORK = "malicious_framework"
    C2_COMMUNICATION = "c2_communication"
    DATA_EXFILTRATION = "data_exfiltration"
    INJECTION = "injection"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# XcodeGhost & IDE Supply Chain Indicators
# ---------------------------------------------------------------------------

XCODEGHOST_INDICATORS = {
    "init.icloud-analysis.com": "XcodeGhost C2 domain",
    "icloud-analysis": "XcodeGhost indicator",
    "xcodeGhost": "XcodeGhost identifier",
    "xcodeagent": "XcodeGhost agent",
    "pbxproj_backd00r": "XcodeGhost backdoor marker",
}

MALICIOUS_FRAMEWORK_PATTERNS = {
    "CoreServices_malicious": "Malicious CoreServices",
    "CoreServices_custom": "Custom CoreServices variant",
    "IOKit_hijacked": "Hijacked IOKit framework",
    "SystemFramework": "Custom System Framework",
    "_CFRuntimeClass": "Runtime class hijacking",
}

DATA_EXFILTRATION_APIS = {
    "sendBeacon": "Data beacon sending",
    "NSURLConnection": "Network connection",
    "CFNetworkConnection": "Low-level network access",
    "socket": "Raw socket usage",
    "gethostbyname": "DNS resolution",
    "NSLog": "System logging abuse",
    "pasteboard": "Pasteboard access",
    "getenv": "Environment variable access",
}

C2_COMMUNICATION_PATTERNS = {
    "http://": "Unencrypted HTTP",
    "ftp://": "FTP protocol",
    "telnet://": "Telnet protocol",
    "nc ": "Netcat usage",
    "ncat": "Ncat usage",
    "bind_shell": "Bind shell",
    "reverse_shell": "Reverse shell",
    "/tmp/": "Suspicious temp files",
    "/var/tmp/": "Suspicious temp directory",
}

SUSPICIOUS_URLS = [
    "icloud-analysis.com",
    "apple-data-sync.com",
    "os.apple.com",
    "system.update.local",
    "update.myapp.local",
    "analytics.local",
    "stats.local",
    "metrics.local",
]

KNOWN_MALICIOUS_SDKS = {
    "TestFlight_malicious": "Fake TestFlight SDK",
    "CrashReporter_backdoor": "Malicious crash reporter",
    "Analytics_spyware": "Spyware analytics",
    "AdNetwork_malware": "Malicious ad network",
}

INJECTION_PATTERNS = [
    "dlopen",
    "dlsym",
    "image_injector",
    "mach_inject",
    "dyld_insert_libraries",
    "DYLD_INSERT_LIBRARIES",
    "LD_PRELOAD",
    "interpose",
    "fishhook",
]

SUSPICIOUS_COMPILER_FLAGS = [
    "-flto",  # Link-time optimization (can hide code)
    "-fcf-protection=none",  # Disable control flow protection
    "-fno-stack-protector",  # Disable stack protection
    "-fno-pie",  # Disable PIE
    "-mno-ssse3",  # Disable SIMD
]

# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class SupplyChainIndicator:
    """供应链攻击指标。"""

    indicator_type: str
    evidence: str
    confidence: float  # 0.0-1.0
    malware_family: str = ""
    description: str = ""
    mitre_id: str = "T1195.001"


@dataclass
class XcodeGhostResult:
    """XcodeGhost检测结果。"""

    indicators: List[SupplyChainIndicator] = field(default_factory=list)
    infected_frameworks: List[str] = field(default_factory=list)
    c2_urls: List[str] = field(default_factory=list)
    data_exfil_risks: List[str] = field(default_factory=list)
    is_xcodeghost: bool = False
    is_compromised: bool = False
    malware_families: List[str] = field(default_factory=list)
    suspicious_frameworks: List[str] = field(default_factory=list)
    injection_methods: List[str] = field(default_factory=list)
    suspicious_symbols: List[str] = field(default_factory=list)
    total_risk_score: float = 0.0
    risk_level: str = "low"
    mitre_techniques: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# XcodeGhost Detector
# ---------------------------------------------------------------------------


class XcodeGhostDetector:
    """XcodeGhost及IDE供应链攻击检测引擎。"""

    def __init__(self) -> None:
        """Initialize XcodeGhost detector."""
        self.logger = logging.getLogger(__name__)
        self.logger.debug("XcodeGhostDetector initialized")

    def analyze(
        self, strings: List[str], binary_content: Optional[bytes] = None
    ) -> XcodeGhostResult:
        """
        检测XcodeGhost及供应链攻击。

        Args:
            strings: 字符串列表
            binary_content: 二进制内容 (可选)

        Returns:
            XcodeGhostResult with comprehensive findings
        """
        if not isinstance(strings, list):
            raise TypeError("strings must be list")

        result = XcodeGhostResult()
        combined = " ".join(strings)

        # 1. Detect XcodeGhost indicators
        self._detect_xcodeghost(strings, result)

        # 2. Detect malicious frameworks
        self._detect_malicious_frameworks(strings, result)

        # 3. Detect C2 communication patterns
        self._detect_c2_communication(strings, result)

        # 4. Detect data exfiltration
        self._detect_data_exfiltration(strings, result)

        # 5. Detect injection methods
        self._detect_injection_methods(strings, result)

        # 6. Detect suspicious URLs
        self._detect_suspicious_urls(strings, result)

        # 7. Detect known malicious SDKs
        self._detect_malicious_sdks(strings, result)

        # 8. Analyze binary content for signatures
        if binary_content:
            self._analyze_binary_signatures(binary_content, result)

        # 9. Generate risk assessment
        self._assess_risk(result)

        # 10. Generate recommendations
        self._generate_recommendations(result)

        # 11. Map MITRE techniques
        self._map_mitre_techniques(result)

        self.logger.info(
            f"XcodeGhost detection complete: is_xcodeghost={result.is_xcodeghost}, "
            f"indicators={len(result.indicators)}, risk_level={result.risk_level}"
        )
        return result

    def _detect_xcodeghost(self, strings: List[str], result: XcodeGhostResult) -> None:
        """检测XcodeGhost特征。"""
        combined = " ".join(strings)

        for indicator, description in XCODEGHOST_INDICATORS.items():
            if indicator in combined:
                result.is_xcodeghost = True
                result.is_compromised = True
                result.malware_families.append("XcodeGhost")

                indicator_obj = SupplyChainIndicator(
                    indicator_type="xcodeghost_signature",
                    evidence=indicator,
                    confidence=0.95,
                    malware_family="XcodeGhost",
                    description=description,
                )
                result.indicators.append(indicator_obj)
                self.logger.warning(f"Found XcodeGhost indicator: {indicator}")

    def _detect_malicious_frameworks(self, strings: List[str], result: XcodeGhostResult) -> None:
        """检测恶意框架。"""
        combined = " ".join(strings)

        for framework, description in MALICIOUS_FRAMEWORK_PATTERNS.items():
            if framework in combined:
                result.suspicious_frameworks.append(framework)
                result.is_compromised = True

                indicator_obj = SupplyChainIndicator(
                    indicator_type="malicious_framework",
                    evidence=framework,
                    confidence=0.8,
                    description=description,
                )
                result.indicators.append(indicator_obj)
                result.infected_frameworks.append(framework)
                self.logger.warning(f"Found suspicious framework: {framework}")

        # Check for CoreServices anomalies
        if "CoreServices" in combined:
            # Check if it's being manipulated
            suspicious_patterns = [
                "CoreServices+",
                "_CoreServices_",
                "CoreServices_private",
            ]
            for pattern in suspicious_patterns:
                if pattern in combined:
                    result.suspicious_frameworks.append(pattern)
                    self.logger.debug(f"Found CoreServices anomaly: {pattern}")

    def _detect_c2_communication(self, strings: List[str], result: XcodeGhostResult) -> None:
        """检测C&C通信。"""
        combined = " ".join(strings)

        for pattern, description in C2_COMMUNICATION_PATTERNS.items():
            if pattern in combined:
                indicator_obj = SupplyChainIndicator(
                    indicator_type="c2_communication",
                    evidence=pattern,
                    confidence=0.7,
                    description=description,
                )
                result.indicators.append(indicator_obj)
                result.c2_urls.append(pattern)
                self.logger.debug(f"Found C2 pattern: {pattern}")

        # Extract potential C2 URLs
        url_pattern = re.compile(r"https?://[a-zA-Z0-9.-]+\.[a-z]{2,}")
        for s in strings:
            for match in url_pattern.finditer(s):
                url = match.group(0)
                # Check against known suspicious patterns
                if any(suspicious in url for suspicious in SUSPICIOUS_URLS):
                    result.c2_urls.append(url)
                    self.logger.warning(f"Found suspicious URL: {url}")

    def _detect_data_exfiltration(self, strings: List[str], result: XcodeGhostResult) -> None:
        """检测数据窃取。"""
        combined = " ".join(strings)

        for api, description in DATA_EXFILTRATION_APIS.items():
            if api in combined:
                result.data_exfil_risks.append(description)

                # Higher confidence if multiple exfil APIs present
                confidence = 0.6
                if len(result.data_exfil_risks) > 1:
                    confidence = 0.8

                indicator_obj = SupplyChainIndicator(
                    indicator_type="data_exfiltration",
                    evidence=api,
                    confidence=confidence,
                    description=description,
                )
                result.indicators.append(indicator_obj)
                self.logger.debug(f"Found exfil API: {api}")

    def _detect_injection_methods(self, strings: List[str], result: XcodeGhostResult) -> None:
        """检测注入方法。"""
        combined = " ".join(strings)

        for pattern in INJECTION_PATTERNS:
            if pattern in combined:
                result.injection_methods.append(pattern)
                result.is_compromised = True

                indicator_obj = SupplyChainIndicator(
                    indicator_type="injection_method",
                    evidence=pattern,
                    confidence=0.85,
                    description=f"Code injection technique: {pattern}",
                )
                result.indicators.append(indicator_obj)
                self.logger.warning(f"Found injection pattern: {pattern}")

    def _detect_suspicious_urls(self, strings: List[str], result: XcodeGhostResult) -> None:
        """检测可疑URL。"""
        combined = " ".join(strings)

        for suspicious_url in SUSPICIOUS_URLS:
            if suspicious_url in combined:
                result.c2_urls.append(suspicious_url)
                result.is_compromised = True

                indicator_obj = SupplyChainIndicator(
                    indicator_type="c2_url",
                    evidence=suspicious_url,
                    confidence=0.85,
                    description=f"Known malicious C2 URL: {suspicious_url}",
                )
                result.indicators.append(indicator_obj)
                self.logger.warning(f"Found suspicious URL: {suspicious_url}")

    def _detect_malicious_sdks(self, strings: List[str], result: XcodeGhostResult) -> None:
        """检测恶意SDK。"""
        combined = " ".join(strings)

        for sdk, description in KNOWN_MALICIOUS_SDKS.items():
            if sdk in combined:
                result.malware_families.append(sdk)
                result.is_compromised = True

                indicator_obj = SupplyChainIndicator(
                    indicator_type="malicious_sdk",
                    evidence=sdk,
                    confidence=0.9,
                    malware_family=sdk,
                    description=description,
                )
                result.indicators.append(indicator_obj)
                self.logger.warning(f"Found malicious SDK: {sdk}")

    def _analyze_binary_signatures(self, binary_content: bytes, result: XcodeGhostResult) -> None:
        """分析二进制签名。"""
        # Look for binary strings that indicate tampering
        binary_str = binary_content.decode("utf-8", errors="ignore")

        # Check for suspicious sections
        suspicious_sections = [
            b"__text_injected",
            b"__payload",
            b"__backdoor",
            b"__c2",
        ]

        for section in suspicious_sections:
            if section in binary_content:
                result.suspicious_symbols.append(section.decode())
                result.is_compromised = True
                self.logger.warning(f"Found suspicious section: {section}")

    def _assess_risk(self, result: XcodeGhostResult) -> None:
        """评估风险。"""
        score = 0.0

        # XcodeGhost detected
        if result.is_xcodeghost:
            score += 5.0
            result.malware_families.append("XcodeGhost")

        # Malicious frameworks
        score += len(result.infected_frameworks) * 2.0

        # C2 URLs
        score += len(result.c2_urls) * 1.5

        # Data exfiltration APIs
        score += len(result.data_exfil_risks) * 1.0

        # Injection methods
        score += len(result.injection_methods) * 1.5

        # Indicators confidence
        for indicator in result.indicators:
            if indicator.confidence >= 0.8:
                score += 0.8
            elif indicator.confidence >= 0.6:
                score += 0.5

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

    def _generate_recommendations(self, result: XcodeGhostResult) -> None:
        """生成建议。"""

        if result.is_xcodeghost:
            result.recommendations.append(
                "CRITICAL: Application is infected with XcodeGhost or similar malware. "
                "Do not deploy. Contact security team immediately."
            )

        if result.is_compromised:
            result.recommendations.append(
                "Application shows signs of supply chain compromise. Rebuild from clean tools."
            )

        if result.malware_families:
            result.recommendations.append(
                f"Detected malware families: {', '.join(result.malware_families)}. "
                "Verify build environment integrity."
            )

        if result.infected_frameworks:
            result.recommendations.append(
                "Check framework integrity. Verify against official sources."
            )

        if result.c2_urls:
            result.recommendations.append(
                "Detected C2 communication patterns. Perform network isolation."
            )

        if result.injection_methods:
            result.recommendations.append(
                "Code injection detected. Enable code signing enforcement."
            )

    def _map_mitre_techniques(self, result: XcodeGhostResult) -> None:
        """映射MITRE技术。"""
        result.mitre_techniques.append("T1195.001")  # Supply Chain Compromise - Developer Tools

        if result.is_xcodeghost:
            result.mitre_techniques.append("T1195")  # Supply Chain Compromise

        if result.injection_methods:
            result.mitre_techniques.append("T1137")  # Office Application Startup
            result.mitre_techniques.append("T1546")  # Event Triggered Execution

        if result.c2_urls:
            result.mitre_techniques.append("T1071")  # Application Layer Protocol

        if result.data_exfil_risks:
            result.mitre_techniques.append("T1041")  # Exfiltration Over C2 Channel

    def get_summary(self, result: XcodeGhostResult) -> Dict[str, Any]:
        """获取检测摘要。"""
        return {
            "is_xcodeghost": result.is_xcodeghost,
            "is_compromised": result.is_compromised,
            "indicators": len(result.indicators),
            "infected_frameworks": result.infected_frameworks,
            "c2_urls": result.c2_urls,
            "data_exfil_risks": result.data_exfil_risks,
            "malware_families": result.malware_families,
            "injection_methods": result.injection_methods,
            "suspicious_symbols": result.suspicious_symbols,
            "risk_score": round(result.total_risk_score, 1),
            "risk_level": result.risk_level,
            "mitre_techniques": result.mitre_techniques,
            "recommendations": result.recommendations,
        }
