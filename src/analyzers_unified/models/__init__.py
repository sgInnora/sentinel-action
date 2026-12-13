#!/usr/bin/env python3
"""
分析器数据模型

包含基础分析模型和APK专用分析模型。
"""

from .apk_models import (  # 向后兼容别名; 数据模型; 枚举类型; 工厂函数
    APKAnalysisResult,
    APKBasicInfo,
    APKResult,
    Certificate,
    CertificateInfo,
    Component,
    ComponentExportStatus,
    ComponentInfo,
    Deeplink,
    DeeplinkInfo,
    IntentFilterInfo,
    Permission,
    PermissionInfo,
    PermissionProtectionLevel,
    RiskLevel,
    create_apk_analysis_result,
    create_component_info,
    create_permission_info,
)
from .base_models import (
    AnalysisConfig,
    AnalysisResult,
    AnalysisStatus,
    AnalysisType,
    AnalyzerInfo,
    FileInfo,
    Finding,
    SeverityLevel,
)


__all__ = [
    # 基础模型
    "AnalysisStatus",
    "AnalysisType",
    "SeverityLevel",
    "FileInfo",
    "AnalyzerInfo",
    "AnalysisConfig",
    "Finding",
    "AnalysisResult",
    # APK模型 - 枚举
    "PermissionProtectionLevel",
    "ComponentExportStatus",
    "RiskLevel",
    # APK模型 - 数据类
    "PermissionInfo",
    "IntentFilterInfo",
    "ComponentInfo",
    "CertificateInfo",
    "DeeplinkInfo",
    "APKBasicInfo",
    "APKAnalysisResult",
    # APK模型 - 别名
    "APKResult",
    "Permission",
    "Component",
    "Certificate",
    "Deeplink",
    # APK模型 - 工厂函数
    "create_apk_analysis_result",
    "create_permission_info",
    "create_component_info",
]
