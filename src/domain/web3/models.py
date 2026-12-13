# \!/usr/bin/env python3
"""
Web3安全模型

定义Web3安全分析中使用的数据模型和类型。

作者: Claude
日期: 2025-04-15
"""

import json
import os
import uuid
from datetime import datetime
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Union


class ContractLanguage(Enum):
    """合约语言枚举"""

    SOLIDITY = auto()
    VYPER = auto()
    FE = auto()
    YETI = auto()
    CAIRO = auto()
    RUST = auto()
    MOVE = auto()
    HASKELL = auto()
    TEAL = auto()
    GO = auto()
    CADENCE = auto()
    UNKNOWN = auto()


class FindingSeverity(Enum):
    """发现严重性枚举"""

    CRITICAL = 0
    HIGH = 1
    MEDIUM = 2
    LOW = 3
    INFO = 4


class FindingConfidence(Enum):
    """发现置信度枚举"""

    HIGH = auto()
    MEDIUM = auto()
    LOW = auto()


class CodeLocation:
    """代码位置"""

    def __init__(
        self,
        file_path: str,
        line: Optional[int] = None,
        column: Optional[int] = None,
        function: Optional[str] = None,
        contract: Optional[str] = None,
    ):
        """
        初始化代码位置

        Args:
            file_path: 文件路径
            line: 行号
            column: 列号
            function: 函数名
            contract: 合约名
        """
        self.file_path = file_path
        self.line = line
        self.column = column
        self.function = function
        self.contract = contract

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "function": self.function,
            "contract": self.contract,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CodeLocation":
        """从字典创建"""
        return cls(
            file_path=data.get("file_path", ""),
            line=data.get("line"),
            column=data.get("column"),
            function=data.get("function"),
            contract=data.get("contract"),
        )

    def __str__(self) -> str:
        """字符串表示"""
        parts = [self.file_path]
        if self.line:
            parts.append(f"行 {self.line}")
        if self.column:
            parts.append(f"列 {self.column}")
        if self.function:
            parts.append(f"函数 {self.function}")
        if self.contract:
            parts.append(f"合约 {self.contract}")

        return ", ".join(parts)


class SecurityFinding:
    """安全发现"""

    def __init__(
        self,
        id: str,
        title: str,
        description: str,
        severity: FindingSeverity,
        confidence: FindingConfidence,
        category: Optional[str] = None,
        location: Optional[CodeLocation] = None,
        detector: Optional[str] = None,
        impact: Optional[str] = None,
        likelihood: Optional[str] = None,
        remediation: Optional[str] = None,
        references: Optional[List[str]] = None,
        cwe_id: Optional[str] = None,
        created_at: Optional[datetime] = None,
    ):
        """
        初始化安全发现

        Args:
            id: 发现ID
            title: 标题
            description: 描述
            severity: 严重性
            confidence: 置信度
            category: 类别
            location: 代码位置
            detector: 检测器
            impact: 影响
            likelihood: 可能性
            remediation: 修复建议
            references: 参考资料
            cwe_id: CWE ID
            created_at: 创建时间
        """
        self.id = id
        self.title = title
        self.description = description
        self.severity = severity
        self.confidence = confidence
        self.category = category
        self.location = location
        self.detector = detector
        self.impact = impact
        self.likelihood = likelihood
        self.remediation = remediation
        self.references = references or []
        self.cwe_id = cwe_id
        self.created_at = created_at or datetime.now()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.name,
            "confidence": self.confidence.name,
            "category": self.category,
            "location": self.location.to_dict() if self.location else None,
            "detector": self.detector,
            "impact": self.impact,
            "likelihood": self.likelihood,
            "remediation": self.remediation,
            "references": self.references,
            "cwe_id": self.cwe_id,
            "created_at": self.created_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SecurityFinding":
        """从字典创建"""
        # 解析严重性和置信度
        severity = FindingSeverity[data.get("severity", "MEDIUM")]
        confidence = FindingConfidence[data.get("confidence", "MEDIUM")]

        # 解析位置
        location = None
        if data.get("location"):
            location = CodeLocation.from_dict(data["location"])

        # 解析创建时间
        created_at = None
        if data.get("created_at"):
            try:
                created_at = datetime.fromisoformat(data["created_at"])
            except ValueError:
                created_at = datetime.now()

        return cls(
            id=data.get("id", str(uuid.uuid4())),
            title=data.get("title", ""),
            description=data.get("description", ""),
            severity=severity,
            confidence=confidence,
            category=data.get("category"),
            location=location,
            detector=data.get("detector"),
            impact=data.get("impact"),
            likelihood=data.get("likelihood"),
            remediation=data.get("remediation"),
            references=data.get("references", []),
            cwe_id=data.get("cwe_id"),
            created_at=created_at,
        )


class ContractModel:
    """合约模型"""

    def __init__(
        self,
        id: str,
        name: str,
        language: ContractLanguage,
        source_code: Dict[str, str],
        bytecode: Optional[str] = None,
        abi: Optional[List[Dict[str, Any]]] = None,
        compiler_version: Optional[str] = None,
        constructor_args: Optional[str] = None,
        optimized: bool = True,
        optimization_runs: int = 200,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化合约模型

        Args:
            id: 合约ID
            name: 合约名称
            language: 合约语言
            source_code: 源代码字典，文件路径到内容的映射
            bytecode: 字节码
            abi: 应用程序二进制接口
            compiler_version: 编译器版本
            constructor_args: 构造函数参数
            optimized: 是否优化
            optimization_runs: 优化次数
            metadata: 元数据
        """
        self.id = id
        self.name = name
        self.language = language
        self.source_code = source_code
        self.bytecode = bytecode
        self.abi = abi
        self.compiler_version = compiler_version
        self.constructor_args = constructor_args
        self.optimized = optimized
        self.optimization_runs = optimization_runs
        self.metadata = metadata or {}

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "name": self.name,
            "language": self.language.name,
            "source_code": self.source_code,
            "bytecode": self.bytecode,
            "abi": self.abi,
            "compiler_version": self.compiler_version,
            "constructor_args": self.constructor_args,
            "optimized": self.optimized,
            "optimization_runs": self.optimization_runs,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ContractModel":
        """从字典创建"""
        # 解析合约语言
        language = ContractLanguage.SOLIDITY  # 默认为Solidity
        if data.get("language"):
            try:
                language = ContractLanguage[data["language"]]
            except KeyError:
                pass

        return cls(
            id=data.get("id", str(uuid.uuid4())),
            name=data.get("name", ""),
            language=language,
            source_code=data.get("source_code", {}),
            bytecode=data.get("bytecode"),
            abi=data.get("abi"),
            compiler_version=data.get("compiler_version"),
            constructor_args=data.get("constructor_args"),
            optimized=data.get("optimized", True),
            optimization_runs=data.get("optimization_runs", 200),
            metadata=data.get("metadata", {}),
        )


class AnalysisResult:
    """分析结果"""

    def __init__(
        self,
        contract_model: ContractModel,
        success: bool,
        findings: List[SecurityFinding] = None,
        error_message: Optional[str] = None,
        execution_time: float = 0.0,
        analyzer_version: Optional[str] = None,
        analyzer_name: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化分析结果

        Args:
            contract_model: 合约模型
            success: 是否成功
            findings: 发现列表
            error_message: 错误消息
            execution_time: 执行时间
            analyzer_version: 分析器版本
            analyzer_name: 分析器名称
            metadata: 元数据
        """
        self.contract_model = contract_model
        self.success = success
        self.findings = findings or []
        self.error_message = error_message
        self.execution_time = execution_time
        self.analyzer_version = analyzer_version
        self.analyzer_name = analyzer_name
        self.metadata = metadata or {}
        self.created_at = datetime.now()

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "contract_id": self.contract_model.id,
            "success": self.success,
            "findings": [f.to_dict() for f in self.findings],
            "finding_count": len(self.findings),
            "error_message": self.error_message,
            "execution_time": self.execution_time,
            "analyzer_version": self.analyzer_version,
            "analyzer_name": self.analyzer_name,
            "metadata": self.metadata,
            "created_at": self.created_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], contract_model: ContractModel) -> "AnalysisResult":
        """从字典创建"""
        # 解析发现
        findings = []
        for finding_data in data.get("findings", []):
            finding = SecurityFinding.from_dict(finding_data)
            findings.append(finding)

        # 解析创建时间
        created_at = datetime.now()
        if data.get("created_at"):
            try:
                created_at = datetime.fromisoformat(data["created_at"])
            except ValueError:
                pass

        result = cls(
            contract_model=contract_model,
            success=data.get("success", False),
            findings=findings,
            error_message=data.get("error_message"),
            execution_time=data.get("execution_time", 0.0),
            analyzer_version=data.get("analyzer_version"),
            analyzer_name=data.get("analyzer_name"),
            metadata=data.get("metadata", {}),
        )


class AggregatedResult:
    """聚合分析结果"""

    def __init__(
        self,
        analysis_id: str,
        results: List[AnalysisResult],
        start_time: datetime,
        end_time: datetime,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化聚合结果

        Args:
            analysis_id: 分析ID
            results: 分析结果列表
            start_time: 开始时间
            end_time: 结束时间
            metadata: 元数据
        """
        self.analysis_id = analysis_id
        self.results = results
        self.start_time = start_time
        self.end_time = end_time
        self.metadata = metadata or {}

        # 计算汇总数据
        self.total_contracts = len(results)
        self.success_count = sum(1 for r in results if r.success)
        self.fail_count = self.total_contracts - self.success_count

        self.total_findings = sum(len(r.findings) for r in results)
        self.severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

        for r in results:
            for f in r.findings:
                if f.severity.name in self.severity_counts:
                    self.severity_counts[f.severity.name] += 1

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "analysis_id": self.analysis_id,
            "results": [r.to_dict() for r in self.results],
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "duration": (self.end_time - self.start_time).total_seconds(),
            "summary": {
                "total_contracts": self.total_contracts,
                "success_count": self.success_count,
                "fail_count": self.fail_count,
                "total_findings": self.total_findings,
                "severity_counts": self.severity_counts,
            },
            "metadata": self.metadata,
        }
