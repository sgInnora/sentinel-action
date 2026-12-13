#!/usr/bin/env python3
"""
基础数据模型

定义分析器使用的基础数据结构。
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.domain.types import Severity as SeverityLevel


class AnalysisStatus(Enum):
    """分析状态"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class AnalysisType(Enum):
    """分析类型"""

    STATIC = "static"
    DYNAMIC = "dynamic"
    INTERACTIVE = "interactive"


@dataclass
class FileInfo:
    """文件信息"""

    path: str
    name: str
    size: int
    md5: Optional[str] = None
    sha1: Optional[str] = None
    sha256: Optional[str] = None
    mime_type: Optional[str] = None


@dataclass
class AnalyzerInfo:
    """分析器信息"""

    id: str
    name: str
    version: str
    description: str
    author: str
    supported_types: List[str] = field(default_factory=list)


@dataclass
class AnalysisConfig:
    """分析配置"""

    timeout: int = 300  # 秒
    max_memory: int = 1024  # MB
    enable_plugins: bool = True
    custom_options: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    """发现的问题"""

    id: str
    title: str
    description: str
    severity: SeverityLevel
    category: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AnalysisResult:
    """分析结果"""

    analyzer_id: str
    analyzer_name: str
    file_path: str
    start_time: datetime
    status: AnalysisStatus
    end_time: Optional[datetime] = None
    error: Optional[str] = None
    findings: List[Finding] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def duration(self) -> Optional[float]:
        """分析耗时（秒）"""
        if self.start_time and self.end_time:
            return (self.end_time - self.start_time).total_seconds()
        return None

    @property
    def is_success(self) -> bool:
        """是否分析成功"""
        return self.status == AnalysisStatus.COMPLETED

    def get_findings_by_severity(self, severity: SeverityLevel) -> List[Finding]:
        """获取指定严重程度的发现"""
        return [f for f in self.findings if f.severity == severity]
