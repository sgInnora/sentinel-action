#!/usr/bin/env python3

"""
威胁分析器接口定义

定义统一的威胁分析器抽象基类，支持插件化架构。
所有威胁分析器（PE/Mach-O/ELF）都应实现此接口。

作者: Claude
日期: 2026-02-13
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, List, Optional, Set

from .threat_types import ThreatSeverity, ThreatType


class BinaryFormat(StrEnum):
    """二进制格式类型"""

    PE = "pe"  # Windows PE
    ELF = "elf"  # Linux/Android ELF
    MACH_O = "mach-o"  # macOS/iOS Mach-O
    APK = "apk"  # Android APK
    DEX = "dex"  # Android DEX
    UNKNOWN = "unknown"


@dataclass
class ThreatIndicator:
    """威胁指标数据类"""

    type: ThreatType
    severity: ThreatSeverity
    description: str
    evidence: List[str] = field(default_factory=list)
    mitre_id: Optional[str] = None
    mitre_name: Optional[str] = None
    confidence: float = 0.8
    cwe_id: Optional[str] = None
    location: Optional[str] = None  # 函数名/地址/文件位置

    def to_dict(self) -> dict:
        return {
            "type": self.type.name,
            "severity": self.severity.name,
            "description": self.description,
            "evidence": self.evidence,
            "mitre_id": self.mitre_id,
            "mitre_name": self.mitre_name,
            "confidence": self.confidence,
            "cwe_id": self.cwe_id,
            "location": self.location,
        }


@dataclass
class ThreatAnalysisResult:
    """威胁分析结果数据类"""

    binary_path: str
    binary_format: BinaryFormat
    indicators: List[ThreatIndicator] = field(default_factory=list)
    risk_score: float = 0.0
    analysis_time: float = 0.0
    analyzer_name: str = ""

    def add_indicator(self, indicator: ThreatIndicator) -> None:
        """添加威胁指标"""
        self.indicators.append(indicator)

    def calculate_risk_score(self) -> float:
        """计算风险评分（0-10）"""
        if not self.indicators:
            return 0.0

        severity_weights = {
            ThreatSeverity.CRITICAL: 10.0,
            ThreatSeverity.HIGH: 7.5,
            ThreatSeverity.MEDIUM: 5.0,
            ThreatSeverity.LOW: 2.5,
            ThreatSeverity.INFO: 0.5,
        }

        total_score = sum(
            severity_weights.get(ind.severity, 0) * ind.confidence for ind in self.indicators
        )
        max_possible = 10.0 * len(self.indicators)

        self.risk_score = min(10.0, (total_score / max(1, max_possible)) * 10.0)
        return self.risk_score

    def has_critical_threats(self) -> bool:
        """是否存在严重威胁"""
        return any(
            ind.severity in (ThreatSeverity.CRITICAL, ThreatSeverity.HIGH)
            for ind in self.indicators
        )

    def get_indicators_by_type(self, threat_type: ThreatType) -> List[ThreatIndicator]:
        """按类型获取威胁指标"""
        return [ind for ind in self.indicators if ind.type == threat_type]

    def get_indicators_by_severity(self, severity: ThreatSeverity) -> List[ThreatIndicator]:
        """按严重性获取威胁指标"""
        return [ind for ind in self.indicators if ind.severity == severity]

    def to_dict(self) -> dict:
        return {
            "binary_path": self.binary_path,
            "binary_format": self.binary_format.value,
            "indicators": [ind.to_dict() for ind in self.indicators],
            "risk_score": self.risk_score,
            "analysis_time": self.analysis_time,
            "analyzer_name": self.analyzer_name,
            "total_indicators": len(self.indicators),
            "has_critical": self.has_critical_threats(),
        }


class ThreatAnalyzer(ABC):
    """威胁分析器抽象基类

    所有威胁分析器都应实现此接口，以支持插件化架构。
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """分析器名称"""
        pass

    @property
    @abstractmethod
    def supported_formats(self) -> Set[BinaryFormat]:
        """支持的二进制格式"""
        pass

    @abstractmethod
    def analyze(self, binary_path: str, **kwargs: Any) -> ThreatAnalysisResult:
        """分析二进制文件威胁

        Args:
            binary_path: 二进制文件路径
            **kwargs: 额外参数（如深度、超时等）

        Returns:
            ThreatAnalysisResult: 威胁分析结果
        """
        pass

    def can_analyze(self, binary_format: BinaryFormat) -> bool:
        """检查是否支持指定格式"""
        return binary_format in self.supported_formats

    @staticmethod
    def detect_format(binary_path: str) -> BinaryFormat:
        """检测二进制文件格式"""
        import struct

        try:
            with open(binary_path, "rb") as f:
                magic = f.read(4)

            # PE: MZ
            if magic[:2] == b"MZ":
                return BinaryFormat.PE

            # ELF: \x7fELF
            if magic == b"\x7fELF":
                return BinaryFormat.ELF

            # Mach-O: FE ED FA CE / FE ED FA CF / CA FE BA BE / CF FA ED FE
            macho_magics = [
                b"\xfe\xed\xfa\xce",  # MH_MAGIC
                b"\xfe\xed\xfa\xcf",  # MH_MAGIC_64
                b"\xca\xfe\xba\xbe",  # FAT_MAGIC
                b"\xcf\xfa\xed\xfe",  # MH_CIGAM_64 (little endian)
            ]
            if magic in macho_magics:
                return BinaryFormat.MACH_O

            # DEX: dex\n
            if magic == b"dex\n":
                return BinaryFormat.DEX

            # APK: ZIP
            if magic[:2] == b"PK":
                # 需要进一步检查是否为APK
                return BinaryFormat.APK

        except Exception:
            pass

        return BinaryFormat.UNKNOWN
