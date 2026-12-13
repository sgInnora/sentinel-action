#!/usr/bin/env python3
"""
跨平台对比分析引擎 (N16)

对iOS/Android同一应用的安全对比分析。
支持:
- 权限对比：Android permissions vs iOS entitlements
- 加密实现对比：两平台加密API使用差异
- 网络安全对比：TLS配置、证书pinning实现差异
- 存储安全对比：Keychain vs KeyStore使用
- 代码保护对比：混淆、反调试、完整性校验
- 综合安全评分和平台差异报告
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class Platform(Enum):
    """平台枚举"""

    IOS = "ios"
    ANDROID = "android"


class ComparisonCategory(Enum):
    """对比类别枚举"""

    PERMISSIONS = "permissions"
    CRYPTO = "crypto"
    NETWORK = "network"
    STORAGE = "storage"
    CODE_PROTECTION = "code_protection"
    DATA_HANDLING = "data_handling"


# ---------------------------------------------------------------------------
# Constants for Analysis
# ---------------------------------------------------------------------------

# iOS特定的危险权限
IOS_DANGEROUS_ENTITLEMENTS = {
    "com.apple.security.get-task-allow": "Debuggable",
    "com.apple.private.skip-library-validation": "Skip library validation",
    "platform-application": "Platform app",
    "com.apple.system-task-ports": "System task ports",
    "com.apple.private.security.no-sandbox": "No sandbox",
}

# Android特定的危险权限
ANDROID_DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS": "Read contacts",
    "android.permission.WRITE_CONTACTS": "Write contacts",
    "android.permission.READ_CALENDAR": "Read calendar",
    "android.permission.WRITE_CALENDAR": "Write calendar",
    "android.permission.CAMERA": "Camera access",
    "android.permission.ACCESS_FINE_LOCATION": "Fine location",
    "android.permission.ACCESS_COARSE_LOCATION": "Coarse location",
    "android.permission.RECORD_AUDIO": "Record audio",
    "android.permission.READ_CALL_LOG": "Read call log",
    "android.permission.WRITE_CALL_LOG": "Write call log",
    "android.permission.READ_SMS": "Read SMS",
    "android.permission.SEND_SMS": "Send SMS",
    "android.permission.RECEIVE_SMS": "Receive SMS",
    "android.permission.READ_EXTERNAL_STORAGE": "Read external storage",
    "android.permission.WRITE_EXTERNAL_STORAGE": "Write external storage",
}

# iOS加密API
IOS_CRYPTO_APIS = {
    "SecKeyCreateRandomKey": "Secure key generation",
    "SecKeyCreateWithData": "Key import",
    "SecEncryptTransformCreate": "Encryption",
    "SecDecryptTransformCreate": "Decryption",
    "CC_SHA256": "SHA256 hashing",
    "CommonCrypto": "CommonCrypto framework",
    "CryptoKit": "CryptoKit framework",
}

# Android加密API
ANDROID_CRYPTO_APIS = {
    "javax.crypto.Cipher": "Cipher operations",
    "java.security.KeyPairGenerator": "Key pair generation",
    "javax.crypto.KeyGenerator": "Key generation",
    "android.security.keystore.KeyGenParameterSpec": "KeyStore parameters",
    "javax.crypto.spec.SecretKeySpec": "Secret key spec",
    "javax.crypto.spec.IvParameterSpec": "IV parameter spec",
    "android.hardware.fingerprint": "Biometric authentication",
}

# iOS网络安全特性
IOS_NETWORK_FEATURES = {
    "NSURLSessionConfiguration": "URL session config",
    "tlsMinimumSupportedProtocolVersion": "TLS version control",
    "waitsForConnectivity": "Connection handling",
    "allowsCellularAccess": "Network policy",
}

# Android网络安全特性
ANDROID_NETWORK_FEATURES = {
    "NetworkSecurityConfig": "Network security config",
    "CleartextTrafficPolicy": "HTTP cleartext policy",
    "certificatePinning": "Certificate pinning",
    "TrustManager": "Trust manager",
    "SSLContext": "SSL context",
}

# iOS存储安全特性
IOS_STORAGE_FEATURES = {
    "kSecAttrAccessibleWhenUnlocked": "Keychain protection",
    "kSecAttrAccessibleWhenUnlockedThisDeviceOnly": "Device-only protection",
    "SecItemAdd": "Secure storage",
    "SecItemCopyMatching": "Secure retrieval",
    "FileProtectionComplete": "File protection",
}

# Android存储安全特性
ANDROID_STORAGE_FEATURES = {
    "KeyStore": "Android KeyStore",
    "getSharedPreferences": "Shared preferences",
    "MODE_PRIVATE": "Private mode",
    "Cipher.getInstance": "Encryption usage",
    "SharedPreferences.Editor": "Settings storage",
}

# 代码保护特性
CODE_PROTECTION_FEATURES = {
    "anti_debug": "Anti-debugging",
    "code_obfuscation": "Code obfuscation",
    "integrity_check": "Integrity verification",
    "root_detection": "Root/jailbreak detection",
    "emulator_detection": "Emulator detection",
    "reverse_engineering_protection": "RE protection",
}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class PlatformProfile:
    """平台配置文件"""

    platform: Platform = Platform.IOS
    permissions: List[str] = field(default_factory=list)
    crypto_apis: List[str] = field(default_factory=list)
    network_config: List[str] = field(default_factory=list)
    storage_apis: List[str] = field(default_factory=list)
    protection_features: Dict[str, bool] = field(default_factory=dict)
    strings: List[str] = field(default_factory=list)


@dataclass
class ComparisonFinding:
    """对比发现项"""

    category: ComparisonCategory
    severity: str  # low, medium, high, critical
    description: str
    ios_detail: str = ""
    android_detail: str = ""
    recommendation: str = ""


@dataclass
class ComparisonResult:
    """对比分析结果"""

    findings: List[ComparisonFinding] = field(default_factory=list)
    platform_scores: Dict[Platform, float] = field(default_factory=dict)
    category_scores: Dict[ComparisonCategory, float] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_summary: str = ""
    platform_parity: Dict[str, float] = field(default_factory=dict)  # 平台间差异度


# ---------------------------------------------------------------------------
# Cross-Platform Comparator
# ---------------------------------------------------------------------------


class CrossPlatformComparator:
    """跨平台对比分析引擎"""

    def __init__(self) -> None:
        """初始化对比器"""
        pass

    def compare(
        self, ios_profile: PlatformProfile, android_profile: PlatformProfile
    ) -> ComparisonResult:
        """
        对比iOS和Android配置文件。

        Args:
            ios_profile: iOS平台配置文件
            android_profile: Android平台配置文件

        Returns:
            ComparisonResult: 对比结果
        """
        result = ComparisonResult()

        # 权限对比
        self._compare_permissions(ios_profile, android_profile, result)

        # 加密对比
        self._compare_crypto(ios_profile, android_profile, result)

        # 网络安全对比
        self._compare_network(ios_profile, android_profile, result)

        # 存储安全对比
        self._compare_storage(ios_profile, android_profile, result)

        # 代码保护对比
        self._compare_code_protection(ios_profile, android_profile, result)

        # 数据处理对比
        self._compare_data_handling(ios_profile, android_profile, result)

        # 计算评分
        self._calculate_scores(ios_profile, android_profile, result)

        return result

    def _compare_permissions(
        self, ios: PlatformProfile, android: PlatformProfile, result: ComparisonResult
    ) -> None:
        """权限对比"""
        # iOS entitlements
        ios_dangerous = [p for p in ios.permissions if p in IOS_DANGEROUS_ENTITLEMENTS]

        # Android permissions
        android_dangerous = [p for p in android.permissions if p in ANDROID_DANGEROUS_PERMISSIONS]

        # 如果一个平台有危险权限而另一个没有
        if ios_dangerous and not android_dangerous:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.PERMISSIONS,
                    severity="high",
                    description="iOS has dangerous entitlements while Android does not",
                    ios_detail=f"Entitlements: {', '.join(ios_dangerous[:3])}",
                    android_detail="No dangerous permissions detected",
                    recommendation="Review iOS entitlements and remove unnecessary ones",
                )
            )

        if android_dangerous and not ios_dangerous:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.PERMISSIONS,
                    severity="high",
                    description="Android has dangerous permissions while iOS does not",
                    ios_detail="No dangerous entitlements detected",
                    android_detail=f"Permissions: {', '.join(android_dangerous[:3])}",
                    recommendation="Review Android permissions and justify dangerous ones",
                )
            )

        # 平衡性检查
        if ios_dangerous and android_dangerous:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.PERMISSIONS,
                    severity="medium",
                    description="Both platforms request sensitive permissions",
                    ios_detail=f"iOS entitlements: {len(ios_dangerous)} dangerous items",
                    android_detail=f"Android permissions: {len(android_dangerous)} dangerous items",
                    recommendation="Ensure permission usage is consistent and necessary",
                )
            )

    def _compare_crypto(
        self, ios: PlatformProfile, android: PlatformProfile, result: ComparisonResult
    ) -> None:
        """加密对比"""
        ios_crypto_count = len([a for a in ios.crypto_apis if a in IOS_CRYPTO_APIS])
        android_crypto_count = len([a for a in android.crypto_apis if a in ANDROID_CRYPTO_APIS])

        # 检查加密实现均衡性
        if ios_crypto_count == 0 and android_crypto_count == 0:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.CRYPTO,
                    severity="critical",
                    description="Neither platform uses recognized crypto APIs",
                    ios_detail="No iOS crypto APIs detected",
                    android_detail="No Android crypto APIs detected",
                    recommendation="Implement proper cryptographic operations on both platforms",
                )
            )

        if ios_crypto_count == 0 and android_crypto_count > 0:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.CRYPTO,
                    severity="high",
                    description="Crypto implementation missing on iOS",
                    ios_detail="No crypto APIs detected",
                    android_detail=f"Found {android_crypto_count} crypto APIs",
                    recommendation="Ensure iOS implements equivalent cryptographic operations",
                )
            )

        if android_crypto_count == 0 and ios_crypto_count > 0:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.CRYPTO,
                    severity="high",
                    description="Crypto implementation missing on Android",
                    ios_detail=f"Found {ios_crypto_count} crypto APIs",
                    android_detail="No crypto APIs detected",
                    recommendation="Ensure Android implements equivalent cryptographic operations",
                )
            )

        # 检查现代加密框架使用
        ios_modern = any("CryptoKit" in a or "CommonCrypto" in a for a in ios.crypto_apis)
        android_modern = any("KeyStore" in a for a in android.crypto_apis)

        if ios_modern and android_modern:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.CRYPTO,
                    severity="low",
                    description="Both platforms use modern cryptographic frameworks",
                    ios_detail="Using CryptoKit/CommonCrypto",
                    android_detail="Using Android KeyStore",
                    recommendation="Maintain use of modern frameworks on both platforms",
                )
            )

    def _compare_network(
        self, ios: PlatformProfile, android: PlatformProfile, result: ComparisonResult
    ) -> None:
        """网络安全对比"""
        ios_network = len([f for f in ios.network_config if f in IOS_NETWORK_FEATURES])
        android_network = len([f for f in android.network_config if f in ANDROID_NETWORK_FEATURES])

        # 检查TLS配置
        ios_has_tls = any("tls" in f.lower() for f in ios.network_config)
        android_has_tls = any(
            "CleartextTrafficPolicy" in f or "tlsMin" in f for f in android.network_config
        )

        if not ios_has_tls and not android_has_tls:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.NETWORK,
                    severity="high",
                    description="Neither platform explicitly configures TLS security",
                    ios_detail="No TLS configuration detected",
                    android_detail="No cleartext traffic policy configured",
                    recommendation="Configure strict TLS requirements on both platforms",
                )
            )

        # 检查证书pinning
        ios_pinning = any("pinning" in f.lower() or "certificate" in f.lower() for f in ios.strings)
        android_pinning = any(
            "pinning" in f.lower() or "certificate" in f.lower() for f in android.strings
        )

        if not ios_pinning and not android_pinning:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.NETWORK,
                    severity="medium",
                    description="Certificate pinning not implemented on either platform",
                    ios_detail="No iOS pinning detected",
                    android_detail="No Android pinning detected",
                    recommendation="Implement certificate pinning to prevent MITM attacks",
                )
            )

        # 网络配置差异
        if ios_network > 0 and android_network == 0:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.NETWORK,
                    severity="medium",
                    description="Network security configuration unbalanced",
                    ios_detail=f"Configured: {ios_network} features",
                    android_detail="No network security configuration",
                    recommendation="Configure network security on Android to match iOS",
                )
            )

    def _compare_storage(
        self, ios: PlatformProfile, android: PlatformProfile, result: ComparisonResult
    ) -> None:
        """存储安全对比"""
        ios_storage = len([a for a in ios.storage_apis if a in IOS_STORAGE_FEATURES])
        android_storage = len([a for a in android.storage_apis if a in ANDROID_STORAGE_FEATURES])

        # Keychain使用情况
        ios_has_keychain = any("Keychain" in a or "SecItem" in a for a in ios.storage_apis)

        # KeyStore使用情况
        android_has_keystore = any("KeyStore" in a for a in android.storage_apis)

        if ios_has_keychain and not android_has_keystore:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.STORAGE,
                    severity="high",
                    description="iOS uses Keychain but Android doesn't use KeyStore",
                    ios_detail="Keychain for secure storage",
                    android_detail="No Android KeyStore usage detected",
                    recommendation="Use Android KeyStore for sensitive data storage",
                )
            )

        if android_has_keystore and not ios_has_keychain:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.STORAGE,
                    severity="high",
                    description="Android uses KeyStore but iOS doesn't use Keychain",
                    ios_detail="No iOS Keychain usage detected",
                    android_detail="KeyStore for secure storage",
                    recommendation="Use iOS Keychain for sensitive data storage",
                )
            )

        # 检查不安全的存储
        ios_shared_prefs = any("UserDefaults" in a or "plist" in a.lower() for a in ios.strings)
        android_shared_prefs = any(
            "SharedPreferences" in a or "sharedpreferences" in a.lower() for a in android.strings
        )

        if (ios_shared_prefs or android_shared_prefs) and (
            not ios_has_keychain or not android_has_keystore
        ):
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.STORAGE,
                    severity="medium",
                    description="Sensitive data may be stored in non-secure locations",
                    ios_detail="Possible UserDefaults usage for sensitive data",
                    android_detail="Possible SharedPreferences usage for sensitive data",
                    recommendation="Use secure storage mechanisms (Keychain/KeyStore) for sensitive data",
                )
            )

    def _compare_code_protection(
        self, ios: PlatformProfile, android: PlatformProfile, result: ComparisonResult
    ) -> None:
        """代码保护对比"""
        ios_protections = [k for k, v in ios.protection_features.items() if v]
        android_protections = [k for k, v in android.protection_features.items() if v]

        # 检查保护缺失
        if not ios_protections and not android_protections:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.CODE_PROTECTION,
                    severity="high",
                    description="Neither platform implements code protection measures",
                    ios_detail="No protection features detected",
                    android_detail="No protection features detected",
                    recommendation="Implement anti-tampering and anti-debugging measures on both platforms",
                )
            )

        # 检查不均衡
        ios_protection_count = len(ios_protections)
        android_protection_count = len(android_protections)

        if ios_protection_count > android_protection_count:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.CODE_PROTECTION,
                    severity="medium",
                    description="Android has fewer code protection mechanisms than iOS",
                    ios_detail=f"Protection features: {ios_protection_count}",
                    android_detail=f"Protection features: {android_protection_count}",
                    recommendation="Add more protection mechanisms to Android app",
                )
            )

        if android_protection_count > ios_protection_count:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.CODE_PROTECTION,
                    severity="medium",
                    description="iOS has fewer code protection mechanisms than Android",
                    ios_detail=f"Protection features: {ios_protection_count}",
                    android_detail=f"Protection features: {android_protection_count}",
                    recommendation="Add more protection mechanisms to iOS app",
                )
            )

    def _compare_data_handling(
        self, ios: PlatformProfile, android: PlatformProfile, result: ComparisonResult
    ) -> None:
        """数据处理对比"""
        # 检查敏感数据日志
        ios_logging = any("log" in s.lower() or "debug" in s.lower() for s in ios.strings)
        android_logging = any("log" in s.lower() or "debug" in s.lower() for s in android.strings)

        if ios_logging and android_logging:
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.DATA_HANDLING,
                    severity="medium",
                    description="Both platforms may be logging sensitive information",
                    ios_detail="Logging detected in iOS code",
                    android_detail="Logging detected in Android code",
                    recommendation="Disable sensitive logging in production builds",
                )
            )

        # 检查缓存处理
        ios_cache = any("cache" in s.lower() or "tmp" in s.lower() for s in ios.strings)
        android_cache = any("cache" in s.lower() or "tmp" in s.lower() for s in android.strings)

        if (ios_cache or android_cache) and not any(
            "secure" in s.lower() or "encrypted" in s.lower() for s in ios.strings + android.strings
        ):
            result.findings.append(
                ComparisonFinding(
                    category=ComparisonCategory.DATA_HANDLING,
                    severity="medium",
                    description="Cache handling may not be secure on one or both platforms",
                    ios_detail="Cache operations detected" if ios_cache else "No cache operations",
                    android_detail=(
                        "Cache operations detected" if android_cache else "No cache operations"
                    ),
                    recommendation="Ensure cached data is encrypted and cleared on logout",
                )
            )

    def _calculate_scores(
        self, ios: PlatformProfile, android: PlatformProfile, result: ComparisonResult
    ) -> None:
        """计算评分"""
        # 平台得分（0-10，越高越安全）
        ios_score = 5.0
        android_score = 5.0

        # 基于发现项调整分数
        for finding in result.findings:
            adjustment = 0
            if finding.severity == "critical":
                adjustment = -2.0
            elif finding.severity == "high":
                adjustment = -1.5
            elif finding.severity == "medium":
                adjustment = -0.5

            if "iOS" in finding.ios_detail or finding.description.startswith("iOS"):
                ios_score += adjustment
            if "Android" in finding.android_detail or finding.description.startswith("Android"):
                android_score += adjustment

        # 加密、网络安全、存储安全加分
        if any(a in ios.crypto_apis for a in ["CryptoKit", "CommonCrypto"]):
            ios_score += 1.0
        if any(a in android.crypto_apis for a in ["KeyStore"]):
            android_score += 1.0

        if any(f in ios.network_config for f in ["tlsMinimumSupportedProtocolVersion"]):
            ios_score += 1.0
        if any(f in android.network_config for f in ["CleartextTrafficPolicy"]):
            android_score += 1.0

        if any(a in ios.storage_apis for a in ["Keychain", "SecItem"]):
            ios_score += 1.0
        if any(a in android.storage_apis for a in ["KeyStore"]):
            android_score += 1.0

        # 限制在0-10范围
        ios_score = max(0.0, min(10.0, ios_score))
        android_score = max(0.0, min(10.0, android_score))

        result.platform_scores[Platform.IOS] = ios_score
        result.platform_scores[Platform.ANDROID] = android_score

        # 类别得分
        for category in ComparisonCategory:
            category_findings = [f for f in result.findings if f.category == category]
            if category_findings:
                avg_severity = sum(
                    {"critical": 10, "high": 7, "medium": 4, "low": 1}.get(f.severity, 5)
                    for f in category_findings
                ) / len(category_findings)
                category_score = max(0.0, 10.0 - avg_severity)
            else:
                category_score = 8.0

            result.category_scores[category] = category_score

        # 综合风险评分
        result.risk_score = (ios_score + android_score) / 2.0

        # 平台间差异
        result.platform_parity["parity_ratio"] = 1.0 - (abs(ios_score - android_score) / 10.0)

        # 风险摘要
        if result.risk_score >= 8.0:
            result.risk_summary = "Both platforms implement strong security measures"
        elif result.risk_score >= 6.0:
            result.risk_summary = "Platforms have adequate security but with some issues"
        elif result.risk_score >= 4.0:
            result.risk_summary = "Significant security gaps on one or both platforms"
        else:
            result.risk_summary = "Critical security vulnerabilities across platforms"

    def get_summary(self) -> str:
        """获取分析摘要"""
        return "CrossPlatformComparator - iOS/Android security comparison engine"
