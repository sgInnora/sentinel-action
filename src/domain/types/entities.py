"""
统一实体定义 — 替代18+ SecurityFinding / 20+ AnalysisResult 分散定义

设计决策(5LLM共识):
- 使用Pydantic BaseModel而非frozen dataclass (R3 Critic胜出理由):
  - 自动验证(confidence范围0-1)
  - 内置序列化/反序列化
  - JSON Schema生成
  - from_dict() 免费获得
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from .enums import RiskLevel, Severity


class SecurityFinding(BaseModel):
    """统一安全发现实体 — 替代18处分散定义

    所有安全分析工具产出的发现都应使用此类型。
    """

    rule_id: str = ""
    title: str = ""
    description: str = ""
    severity: Severity = Severity.INFO
    risk_level: Optional[RiskLevel] = None
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    cwe_id: Optional[str] = None
    cvss: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    evidence: str = ""
    remediation: str = ""
    references: List[str] = Field(default_factory=list)
    module: str = ""
    metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=datetime.utcnow)

    model_config = {"frozen": False, "extra": "allow"}

    def get_risk_level(self) -> RiskLevel:
        """获取风险等级,优先使用显式设置,否则从severity推导"""
        if self.risk_level is not None:
            return self.risk_level
        return RiskLevel.from_severity(self.severity)


class AnalysisResult(BaseModel):
    """统一分析结果 — 替代20处分散定义"""

    findings: List[SecurityFinding] = Field(default_factory=list)
    scan_duration: float = 0.0
    scanned_files: int = 0
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    model_config = {"extra": "allow"}

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def risk_score(self) -> float:
        """加权风险评分 0-100"""
        if not self.findings:
            return 0.0
        total = sum(f.severity.numeric_weight for f in self.findings)
        return min(100.0, total / max(len(self.findings), 1) * 5)

    @property
    def severity_distribution(self) -> Dict[str, int]:
        """按严重级别统计分布"""
        dist: Dict[str, int] = {}
        for f in self.findings:
            key = f.severity.value
            dist[key] = dist.get(key, 0) + 1
        return dist
