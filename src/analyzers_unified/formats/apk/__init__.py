# APK analyzer - 统一能力入口

# 增强型统一分析器 - 集成所有APK分析能力
try:
    from .enhanced_apk_analyzer import EnhancedAPKAnalyzer, analyze_apk
    from .enhanced_apk_analyzer import EnhancedAPKAnalyzer as APKAnalyzer

    ENHANCED_ANALYZER_AVAILABLE = True
except (ImportError, AttributeError):
    ENHANCED_ANALYZER_AVAILABLE = False
    EnhancedAPKAnalyzer = None  # type: ignore[assignment,misc]
    APKAnalyzer = None  # type: ignore[assignment,misc]
    analyze_apk = None  # type: ignore[assignment]

# 注意：如果需要访问原始的简化版 APKAnalyzer，请使用：
# from .apk_analyzer import APKAnalyzer as LegacyAPKAnalyzer

# AI增强分析器
try:
    from .ai_apk_analyzer import AIEnhancedAPKAnalyzer

    AI_ANALYZER_AVAILABLE = True
except ImportError:
    AI_ANALYZER_AVAILABLE = False

# Native代码分析器
try:
    from .native_apk_analyzer import NativeAPKAnalyzer

    NATIVE_ANALYZER_AVAILABLE = True
except ImportError:
    NATIVE_ANALYZER_AVAILABLE = False

# 核心功能组件
try:
    from .core.cert_analyzer import CertificateAnalyzer
    from .core.deeplink_analyzer import DeepLinkAnalyzer
    from .core.enhanced_certificate_analyzer import EnhancedCertificateAnalyzer
    from .core.manifest_parser import ManifestParser
    from .core.string_extractor import StringExtractor
    from .core.task_hijacking_detector import TaskHijackingDetector

    CORE_COMPONENTS_AVAILABLE = True
except ImportError:
    CORE_COMPONENTS_AVAILABLE = False

# 安全检测组件
try:
    from .security_detector import APKSecurityDetector

    SECURITY_DETECTOR_AVAILABLE = True
except ImportError:
    SECURITY_DETECTOR_AVAILABLE = False

# 导出所有可用组件
__all__ = []

if ENHANCED_ANALYZER_AVAILABLE:
    __all__.extend(["APKAnalyzer", "EnhancedAPKAnalyzer", "analyze_apk"])

# 条件导出其他组件
if AI_ANALYZER_AVAILABLE:
    __all__.append("AIEnhancedAPKAnalyzer")

if NATIVE_ANALYZER_AVAILABLE:
    __all__.append("NativeAPKAnalyzer")

if CORE_COMPONENTS_AVAILABLE:
    __all__.extend(
        [
            "CertificateAnalyzer",
            "DeepLinkAnalyzer",
            "EnhancedCertificateAnalyzer",
            "ManifestParser",
            "StringExtractor",
            "TaskHijackingDetector",
        ]
    )

if SECURITY_DETECTOR_AVAILABLE:
    __all__.append("APKSecurityDetector")

# ManifestAnalyzer — dangerous permission detection (INSTALL_PACKAGES / BIND_DEVICE_ADMIN /
# SYSTEM_ALERT_WINDOW / WRITE_SECURE_SETTINGS / READ_LOGS, all severity=high)
try:
    from .manifest_analyzer import ManifestAnalyzer

    MANIFEST_ANALYZER_AVAILABLE = True
    __all__.append("ManifestAnalyzer")
except ImportError:
    MANIFEST_ANALYZER_AVAILABLE = False

# APK Signature Scheme detection (v1/v2/v3/v4 + Janus CVE-2017-13156)
try:
    from ...core.signature_verifier import (
        SignatureSchemeResult,
        check_janus_vulnerability,
        detect_signature_schemes,
    )

    SIGNATURE_VERIFIER_AVAILABLE = True
    __all__.extend(
        [
            "SignatureSchemeResult",
            "check_janus_vulnerability",
            "detect_signature_schemes",
        ]
    )
except ImportError:
    SIGNATURE_VERIFIER_AVAILABLE = False

# H1 Pipeline v2.0 components (CIC 30-round consensus)
try:
    from .finding_quality_scorer import FindingQualityScorer
    from .fp_suppression import FPSuppressionEngine
    from .h1_cross_validator import H1CrossValidator

    H1_PIPELINE_AVAILABLE = True
    __all__.extend(["FPSuppressionEngine", "FindingQualityScorer", "H1CrossValidator"])
except ImportError:
    H1_PIPELINE_AVAILABLE = False
