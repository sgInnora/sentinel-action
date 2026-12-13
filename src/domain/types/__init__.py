"""
Domain Kernel Types — 唯一可信源 (Single Source of Truth)
=========================================================

5LLM共识方案(DeepPlan P0 iter质量审计):
- Severity: str+Enum混合(兼容68%字符串比较代码)
- RiskLevel: str+Enum + Severity映射
- TaskStatus: str+Enum
- SecurityFinding: Pydantic BaseModel(验证+序列化)
- AnalysisResult: Pydantic BaseModel

此模块是项目中这些类型的**唯一定义位置**。
所有其他模块必须从此处导入，禁止重新定义。
"""

from .analysis_result_protocol import AnalysisResultProtocol, is_analysis_result, to_unified_result
from .entities import AnalysisResult, SecurityFinding
from .enums import AnalysisType, FindingSeverity, RiskLevel, Severity, TaskStatus
from .finding_adapter import FindingAdapter
from .finding_converter import FindingConverter
from .unified_finding import (
    AttackVector,
    FindingDeduplicator,
    FindingStats,
    TargetRef,
    UnifiedFinding,
    compute_cvss31_score,
)


__all__ = [
    "Severity",
    "RiskLevel",
    "TaskStatus",
    "AnalysisType",
    "FindingSeverity",
    "SecurityFinding",
    "AnalysisResult",
    "FindingAdapter",
    "UnifiedFinding",
    "TargetRef",
    "AttackVector",
    "FindingDeduplicator",
    "FindingStats",
    "compute_cvss31_score",
    "FindingConverter",
    "AnalysisResultProtocol",
    "is_analysis_result",
    "to_unified_result",
]
