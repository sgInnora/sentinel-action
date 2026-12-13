"""
端口层: Web3 智能合约分析器接口定义

定义 ContractAnalyzerPort 抽象接口，实现依赖倒置原则。
领域层通过此接口调用智能合约分析能力，无需关心具体实现（Slither/Mythril/Manticore 等）。

作者: Antigravity (Innora.ai CTO)
创建: 2026-02-08
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ContractLanguage(Enum):
    """智能合约语言"""

    SOLIDITY = "solidity"
    VYPER = "vyper"
    YUL = "yul"
    WASM = "wasm"
    MOVE = "move"


class FindingSeverity(Enum):
    """漏洞严重性"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingConfidence(Enum):
    """检测置信度"""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class CodeLocation:
    """代码位置信息"""

    file: str
    line_start: int
    line_end: int
    column_start: Optional[int] = None
    column_end: Optional[int] = None
    snippet: Optional[str] = None


@dataclass
class SecurityFinding:
    """安全漏洞发现"""

    id: str
    title: str
    description: str
    severity: FindingSeverity
    confidence: FindingConfidence
    category: str
    location: Optional[CodeLocation] = None
    remediation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ChainInfo:
    """区块链信息"""

    chain_id: int
    name: str
    native_currency: str
    rpc_endpoint: Optional[str] = None


@dataclass
class ContractAnalysisResult:
    """智能合约分析结果容器"""

    success: bool
    contract_address: Optional[str] = None
    language: Optional[ContractLanguage] = None
    findings: List[SecurityFinding] = field(default_factory=list)
    compilation_info: Dict[str, Any] = field(default_factory=dict)
    metrics: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class ContractAnalyzerPort(ABC):
    """
    智能合约分析器端口接口

    遵循六边形架构原则，将智能合约安全分析能力抽象为端口，
    允许不同实现（Slither、Mythril、Manticore、Securify）无缝切换。
    """

    @abstractmethod
    async def is_available(self) -> bool:
        """
        检查分析器是否可用（依赖工具已安装且可执行）

        Returns:
            bool: 可用返回 True
        """
        ...

    @abstractmethod
    async def analyze_contract(
        self,
        contract_path: str,
        language: ContractLanguage = ContractLanguage.SOLIDITY,
        options: Optional[Dict[str, Any]] = None,
    ) -> ContractAnalysisResult:
        """
        分析智能合约源代码

        Args:
            contract_path: 合约文件路径 (.sol/.vy/.yul)
            language: 合约语言
            options: 分析选项 (例如: {"detectors": ["reentrancy"], "optimization": True})

        Returns:
            ContractAnalysisResult: 包含漏洞发现和元数据
        """
        ...

    @abstractmethod
    async def analyze_bytecode(
        self,
        bytecode: str,
        chain_info: Optional[ChainInfo] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> ContractAnalysisResult:
        """
        分析已部署合约字节码

        Args:
            bytecode: 合约字节码 (十六进制字符串)
            chain_info: 区块链信息
            options: 分析选项

        Returns:
            ContractAnalysisResult: 包含漏洞发现
        """
        ...

    @abstractmethod
    async def detect_vulnerabilities(
        self,
        contract_path: str,
        vuln_types: Optional[List[str]] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> List[SecurityFinding]:
        """
        检测特定类型的漏洞

        Args:
            contract_path: 合约文件路径
            vuln_types: 漏洞类型列表 (例如: ["reentrancy", "overflow"])
            options: 检测选项

        Returns:
            List[SecurityFinding]: 发现的漏洞列表
        """
        ...

    @abstractmethod
    async def get_supported_chains(self) -> List[ChainInfo]:
        """
        获取支持的区块链列表

        Returns:
            List[ChainInfo]: 支持的区块链信息
        """
        ...

    @abstractmethod
    async def get_supported_detectors(self) -> Dict[str, str]:
        """
        获取支持的漏洞检测器列表

        Returns:
            Dict[str, str]: 检测器名称到描述的映射
        """
        ...

    @abstractmethod
    async def compile_contract(
        self,
        contract_path: str,
        language: ContractLanguage = ContractLanguage.SOLIDITY,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        编译智能合约

        用于生成字节码、ABI 等编译产物。

        Args:
            contract_path: 合约文件路径
            language: 合约语言
            options: 编译选项 (例如: {"optimize": True, "runs": 200})

        Returns:
            Dict[str, Any]: 编译结果 (bytecode, abi, ast等)
        """
        ...


class ContractAnalyzerNotAvailableError(Exception):
    """智能合约分析器不可用异常"""

    pass


class ContractAnalysisError(Exception):
    """智能合约分析过程异常"""

    pass


class ContractCompilationError(Exception):
    """智能合约编译异常"""

    pass
