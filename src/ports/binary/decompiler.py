"""
端口层: .NET 反编译器接口定义

定义 DotNetDecompilerPort 抽象接口，实现依赖倒置原则。
领域层通过此接口调用反编译能力，无需关心具体实现（ILSpy/dnSpy 等）。

作者: Antigravity (Innora.ai CTO)
创建: 2026-02-06
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class DecompilationFormat(Enum):
    """反编译输出格式"""

    CSHARP = "csharp"  # C# 源码
    IL = "il"  # IL 中间语言
    AST = "ast"  # 抽象语法树 (JSON)


@dataclass
class DecompiledType:
    """反编译后的类型信息"""

    namespace: str
    name: str
    full_name: str
    kind: str  # class, struct, interface, enum, delegate
    base_type: Optional[str] = None
    interfaces: List[str] = field(default_factory=list)
    source_code: Optional[str] = None


@dataclass
class DecompilationResult:
    """反编译结果容器"""

    success: bool
    source_code: str = ""
    types: List[DecompiledType] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)  # 提取的敏感字符串
    error: Optional[str] = None
    metadata: dict = field(default_factory=dict)


class DotNetDecompilerPort(ABC):
    """
    .NET 反编译器端口接口

    遵循六边形架构原则，将反编译能力抽象为端口，
    允许不同实现（ILSpy、dnSpy、JetBrains dotPeek）无缝切换。
    """

    @abstractmethod
    def is_available(self) -> bool:
        """
        检查反编译器是否可用（二进制存在且可执行）

        Returns:
            bool: 可用返回 True
        """
        ...

    @abstractmethod
    def decompile_assembly(
        self, file_path: str, output_format: DecompilationFormat = DecompilationFormat.CSHARP
    ) -> DecompilationResult:
        """
        反编译整个程序集

        Args:
            file_path: PE 文件路径 (.exe/.dll)
            output_format: 输出格式

        Returns:
            DecompilationResult: 包含源码和元数据
        """
        ...

    @abstractmethod
    def decompile_type(
        self,
        file_path: str,
        type_name: str,
        output_format: DecompilationFormat = DecompilationFormat.CSHARP,
    ) -> DecompilationResult:
        """
        反编译指定类型

        Args:
            file_path: PE 文件路径
            type_name: 完全限定类型名 (e.g., "MyNamespace.MyClass")
            output_format: 输出格式

        Returns:
            DecompilationResult: 包含该类型的源码
        """
        ...

    @abstractmethod
    def list_types(self, file_path: str) -> List[DecompiledType]:
        """
        列出程序集中所有类型

        Args:
            file_path: PE 文件路径

        Returns:
            List[DecompiledType]: 类型列表（不含源码）
        """
        ...

    @abstractmethod
    def extract_strings(self, file_path: str, min_length: int = 4) -> List[str]:
        """
        提取程序集中的字符串常量

        用于快速识别 API Key、URL、加密密钥等敏感信息。

        Args:
            file_path: PE 文件路径
            min_length: 最小字符串长度

        Returns:
            List[str]: 字符串列表
        """
        ...


class DecompilerNotAvailableError(Exception):
    """反编译器不可用异常"""

    pass


class DecompilationError(Exception):
    """反编译过程异常"""

    pass
