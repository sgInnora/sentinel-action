"""
端口层: 移动应用安全分析接口

导出移动应用分析器端口接口和相关数据类型。
"""

from .analyzer import (
    AppMetadata,
    ComplianceCheckResult,
    ComplianceFramework,
    MobileAnalysisError,
    MobileAnalysisResult,
    MobileAnalyzerNotAvailableError,
    MobileAnalyzerPort,
    MobilePlatform,
    PlatformNotSupportedError,
    SecurityVulnerability,
    VulnerabilitySeverity,
)


__all__ = [
    "MobileAnalyzerPort",
    "MobileAnalysisResult",
    "SecurityVulnerability",
    "ComplianceCheckResult",
    "AppMetadata",
    "MobilePlatform",
    "ComplianceFramework",
    "VulnerabilitySeverity",
    "MobileAnalyzerNotAvailableError",
    "MobileAnalysisError",
    "PlatformNotSupportedError",
]
