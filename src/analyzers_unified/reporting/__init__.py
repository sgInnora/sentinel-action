#!/usr/bin/env python3
"""
统一报告生成模块 - 合并优化后
========================

此模块实现完整的安全报告生成功能，包括：
1. 基础报告生成器接口 (BaseReportGenerator)
2. 多格式报告生成器 (MultiFormatReportGenerator)
3. 高级POC代码生成
4. 多AI交叉验证
5. 专业安全报告生成

主要组件：
- BaseReportGenerator: 统一报告生成器基类
- MultiFormatReportGenerator: 多格式报告生成器基类
- UnifiedReportGenerator: 高级报告生成器核心
- POCGenerator: 概念验证代码生成器
- MultiAIValidator: 多AI交叉验证系统
- ProfessionalReportFormatter: 专业报告格式化器
"""

# 基础报告生成器
from .base_report_generator import BaseReportGenerator, MultiFormatReportGenerator, ReportType
from .base_report_generator import ReportFormat as BaseReportFormat

# MASVS 2.1 合规报告 (Phase 4.1)
from .masvs_report import (
    CategoryScore,
    ComplianceLevel,
    MASVSCategory,
    MASVSComplianceReport,
    MASVSFinding,
    MASVSReportGenerator,
)
from .multi_ai_validator import AIModel, MultiAIValidator, ValidationResult
from .poc_generator import POCGenerator, POCGeneratorConfig, VulnerabilityType
from .professional_report_formatter import (
    ProfessionalReportFormatter,
    ReportTemplate,
    SecurityStandard,
)
from .professional_report_formatter import ReportFormat as AdvancedReportFormat

# 高级报告生成器 (Phase 7.7)
from .unified_report_generator import UnifiedReportGenerator


# 导出统一的ReportFormat (优先使用基础版本)
ReportFormat = BaseReportFormat

__all__ = [
    # 基础组件
    "BaseReportGenerator",
    "MultiFormatReportGenerator",
    "ReportFormat",
    "ReportType",
    # 高级组件
    "UnifiedReportGenerator",
    "POCGenerator",
    "POCGeneratorConfig",
    "VulnerabilityType",
    "MultiAIValidator",
    "ValidationResult",
    "AIModel",
    "ProfessionalReportFormatter",
    "ReportTemplate",
    "SecurityStandard",
    # MASVS 2.1 合规报告
    "MASVSReportGenerator",
    "MASVSComplianceReport",
    "MASVSFinding",
    "CategoryScore",
    "ComplianceLevel",
    "MASVSCategory",
]

__version__ = "0.3.8-beta"
__author__ = "Innora-Sentinel Team"
