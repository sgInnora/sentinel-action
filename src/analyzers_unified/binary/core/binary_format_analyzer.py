#!/usr/bin/env python3

"""
二进制格式分析器
================

提供二进制文件格式分析的核心数据结构和基础类。
"""

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


class BinaryType(Enum):
    """二进制文件类型"""

    UNKNOWN = "unknown"
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    DEX = "dex"
    APK = "apk"
    JAR = "jar"
    CLASS = "class"
    WASM = "wasm"


class BinaryArch(Enum):
    """二进制架构类型"""

    UNKNOWN = "unknown"
    X86 = "x86"
    X86_64 = "x86_64"
    ARM = "arm"
    ARM64 = "arm64"
    MIPS = "mips"
    MIPS64 = "mips64"
    PPC = "ppc"
    PPC64 = "ppc64"
    SPARC = "sparc"
    SPARC64 = "sparc64"


@dataclass
class BinarySection:
    """二进制节区信息"""

    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    raw_offset: int
    characteristics: int = 0
    data: Optional[bytes] = None
    entropy: float = 0.0

    @property
    def is_executable(self) -> bool:
        """判断是否为可执行节区"""
        return bool(self.characteristics & 0x20000000)

    @property
    def is_writable(self) -> bool:
        """判断是否为可写节区"""
        return bool(self.characteristics & 0x80000000)


@dataclass
class BinarySymbol:
    """二进制符号信息"""

    name: str
    address: int
    size: int = 0
    type: str = "unknown"
    is_imported: bool = False
    is_exported: bool = False
    section: Optional[str] = None
    ordinal: Optional[int] = None


@dataclass
class BinaryImport:
    """二进制导入信息"""

    name: str
    module: str
    address: int = 0
    ordinal: Optional[int] = None
    hint: Optional[int] = None


@dataclass
class BinaryExport:
    """二进制导出信息"""

    name: str
    address: int
    ordinal: int
    forwarded: Optional[str] = None


@dataclass
class BinaryString:
    """二进制字符串信息"""

    value: str
    address: int
    length: int
    encoding: str = "utf-8"
    section: Optional[str] = None


@dataclass
class BinaryInfo:
    """二进制文件基本信息"""

    file_path: str
    file_size: int
    file_hash: str
    binary_type: BinaryType
    architecture: BinaryArch
    bits: int = 32
    endianness: str = "little"
    entry_point: int = 0
    base_address: int = 0
    is_stripped: bool = False
    is_packed: bool = False
    compiler: Optional[str] = None
    timestamp: Optional[int] = None

    # 节区、符号等信息
    sections: List[BinarySection] = field(default_factory=list)
    symbols: List[BinarySymbol] = field(default_factory=list)
    imports: List[BinaryImport] = field(default_factory=list)
    exports: List[BinaryExport] = field(default_factory=list)
    strings: List[BinaryString] = field(default_factory=list)

    # 元数据
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class BinaryAnalysisResult:
    """二进制分析结果"""

    binary_info: BinaryInfo
    analysis_time: float
    success: bool = True
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    # 分析结果详情
    functions: List[Dict[str, Any]] = field(default_factory=list)
    basic_blocks: List[Dict[str, Any]] = field(default_factory=list)
    instructions: List[Dict[str, Any]] = field(default_factory=list)
    control_flow: Dict[str, Any] = field(default_factory=dict)
    data_flow: Dict[str, Any] = field(default_factory=dict)

    # 安全相关
    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)
    suspicious_patterns: List[Dict[str, Any]] = field(default_factory=list)

    # 其他分析结果
    additional_data: Dict[str, Any] = field(default_factory=dict)


class BinaryFormatAnalyzer(ABC):
    """二进制格式分析器基类"""

    def __init__(self, file_path: str) -> None:
        """初始化分析器

        Args:
            file_path: 二进制文件路径
        """
        self.file_path = Path(file_path)
        self._data: Optional[bytes] = None
        self._binary_info: Optional[BinaryInfo] = None

    @abstractmethod
    def analyze(self) -> BinaryAnalysisResult:
        """分析二进制文件

        Returns:
            二进制分析结果
        """
        pass

    @abstractmethod
    def _parse_header(self) -> Dict[str, Any]:
        """解析文件头

        Returns:
            文件头信息
        """
        pass

    @abstractmethod
    def _parse_sections(self) -> List[BinarySection]:
        """解析节区

        Returns:
            节区列表
        """
        pass

    @abstractmethod
    def _parse_symbols(self) -> List[BinarySymbol]:
        """解析符号

        Returns:
            符号列表
        """
        pass

    @abstractmethod
    def _parse_imports(self) -> List[BinaryImport]:
        """解析导入

        Returns:
            导入列表
        """
        pass

    @abstractmethod
    def _parse_exports(self) -> List[BinaryExport]:
        """解析导出

        Returns:
            导出列表
        """
        pass

    def _load_file(self) -> bytes:
        """加载文件内容

        Returns:
            文件内容
        """
        if self._data is None:
            with open(self.file_path, "rb") as f:
                self._data = f.read()
        return self._data

    def _calculate_file_hash(self) -> str:
        """计算文件哈希

        Returns:
            文件SHA256哈希
        """
        data = self._load_file()
        return hashlib.sha256(data).hexdigest()


class BinaryAnalyzerFactory:
    """二进制分析器工厂类"""

    _analyzers: Dict[BinaryType, type] = {}

    @classmethod
    def register(cls, binary_type: BinaryType, analyzer_class: type) -> None:
        """注册分析器

        Args:
            binary_type: 二进制类型
            analyzer_class: 分析器类
        """
        cls._analyzers[binary_type] = analyzer_class

    @classmethod
    def create(cls, file_path: str) -> Optional[BinaryFormatAnalyzer]:
        """创建分析器实例

        Args:
            file_path: 文件路径

        Returns:
            分析器实例，如果无法识别文件类型则返回None
        """
        binary_type = cls._detect_binary_type(file_path)
        analyzer_class = cls._analyzers.get(binary_type)
        if analyzer_class:
            return analyzer_class(file_path)
        return None

    @classmethod
    def _detect_binary_type(cls, file_path: str) -> BinaryType:
        """检测二进制文件类型

        Args:
            file_path: 文件路径

        Returns:
            二进制文件类型
        """
        try:
            with open(file_path, "rb") as f:
                magic = f.read(16)

            # ELF文件
            if magic.startswith(b"\x7fELF"):
                return BinaryType.ELF

            # PE文件
            if magic.startswith(b"MZ"):
                return BinaryType.PE

            # Mach-O文件
            if magic[:4] in (
                b"\xfe\xed\xfa\xce",
                b"\xfe\xed\xfa\xcf",
                b"\xce\xfa\xed\xfe",
                b"\xcf\xfa\xed\xfe",
            ):
                return BinaryType.MACHO

            # DEX文件
            if magic.startswith(b"dex\n"):
                return BinaryType.DEX

            # APK文件 (ZIP格式)
            if magic.startswith(b"PK\x03\x04"):
                if file_path.endswith(".apk"):
                    return BinaryType.APK
                if file_path.endswith(".jar"):
                    return BinaryType.JAR

            # Java Class文件
            if magic.startswith(b"\xca\xfe\xba\xbe"):
                return BinaryType.CLASS

            # WebAssembly文件
            if magic.startswith(b"\x00asm"):
                return BinaryType.WASM

        except Exception:
            pass

        return BinaryType.UNKNOWN


# 创建全局工厂实例
binary_analyzer_factory = BinaryAnalyzerFactory()
