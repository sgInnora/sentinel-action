"""
统一枚举定义 — 替代项目中30+ Severity / 27+ RiskLevel / 11+ TaskStatus 分散定义

设计决策(5LLM共识):
- 使用 str+Enum 而非 IntEnum: 68%现有代码用字符串比较(severity=="high")
- str+Enum确保 `Severity.HIGH == "high"` 为 True, 避免静默逻辑错误
- 每个枚举提供 from_string() 兼容不同大小写格式
"""

from enum import Enum, StrEnum
from typing import Any


class Severity(StrEnum):
    """安全严重级别 — 统一替代30处分散定义

    使用str+Enum确保字符串比较兼容:
        severity = Severity.HIGH
        assert severity == "high"  # True
        assert severity == Severity.HIGH  # True
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @classmethod
    def from_string(cls, value: str) -> "Severity":
        """兼容各种大小写格式的字符串转换"""
        if isinstance(value, cls):
            return value
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        raise ValueError(f"Invalid severity: {value!r}")

    @property
    def numeric_weight(self) -> int:
        """用于风险评分计算的数值权重"""
        weights = {
            "critical": 20,
            "high": 10,
            "medium": 5,
            "low": 1,
            "info": 0,
        }
        return weights[self.value]

    def __gt__(self, other: Any) -> Any:
        if isinstance(other, Severity):
            return self.numeric_weight > other.numeric_weight
        return NotImplemented

    def __ge__(self, other: Any) -> Any:
        if isinstance(other, Severity):
            return self.numeric_weight >= other.numeric_weight
        return NotImplemented

    def __lt__(self, other: Any) -> Any:
        if isinstance(other, Severity):
            return self.numeric_weight < other.numeric_weight
        return NotImplemented

    def __le__(self, other: Any) -> Any:
        if isinstance(other, Severity):
            return self.numeric_weight <= other.numeric_weight
        return NotImplemented


class RiskLevel(StrEnum):
    """风险等级 — 统一替代27处分散定义"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    MINIMAL = "minimal"

    @classmethod
    def from_string(cls, value: str) -> "RiskLevel":
        if isinstance(value, cls):
            return value
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        # 兼容旧代码中可能用"info"表示minimal
        if normalized == "info":
            return cls.MINIMAL
        raise ValueError(f"Invalid risk level: {value!r}")

    @classmethod
    def from_severity(cls, severity: Severity) -> "RiskLevel":
        """从Severity映射到RiskLevel"""
        mapping = {
            Severity.CRITICAL: cls.CRITICAL,
            Severity.HIGH: cls.HIGH,
            Severity.MEDIUM: cls.MEDIUM,
            Severity.LOW: cls.LOW,
            Severity.INFO: cls.MINIMAL,
        }
        return mapping[severity]


class TaskStatus(StrEnum):
    """任务状态 — 统一替代11处分散定义"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"

    @classmethod
    def from_string(cls, value: str) -> "TaskStatus":
        if isinstance(value, cls):
            return value
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        raise ValueError(f"Invalid task status: {value!r}")


class AnalysisType(StrEnum):
    """分析类型 — 统一替代13处分散定义"""

    SECURITY = "security"
    MALWARE = "malware"
    PRIVACY = "privacy"
    COMPLIANCE = "compliance"
    VULNERABILITY = "vulnerability"
    FORENSIC = "forensic"
    REVERSE_ENGINEERING = "reverse_engineering"


class FindingSeverity(StrEnum):
    """发现严重级别(与Severity同义，向后兼容别名)"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def to_severity(self) -> Severity:
        """转换为标准Severity"""
        return Severity(self.value)
