#!/usr/bin/env python3

"""
统一二进制格式分析器框架

此模块定义了统一的二进制格式处理框架，提供了对不同格式二进制文件的加载、解析和分析能力。
它采用抽象工厂模式，支持ELF、PE/EXE、Mach-O等多种二进制格式的扩展。

作者: Claude
日期: 2025-04-06
"""

import hashlib
import logging
import os
from abc import ABC, abstractmethod
from enum import Enum, auto
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple, Union


logger = logging.getLogger("binary_analysis")


class BinaryType(Enum):
    """二进制文件类型枚举"""

    UNKNOWN = auto()
    ELF = auto()
    PE = auto()
    MACHO = auto()
    APK = auto()
    DEX = auto()
    JAR = auto()
    SO = auto()
    DLL = auto()


class BinaryArch(Enum):
    """二进制文件架构枚举"""

    UNKNOWN = auto()
    X86 = auto()
    X86_64 = auto()
    ARM = auto()
    ARM64 = auto()
    MIPS = auto()
    MIPS64 = auto()
    PPC = auto()
    PPC64 = auto()
    RISCV = auto()
    RISCV64 = auto()


class BinaryInfo:
    """二进制文件基本信息类"""

    def __init__(
        self,
        file_path: str,
        binary_type: BinaryType = BinaryType.UNKNOWN,
        arch: BinaryArch = BinaryArch.UNKNOWN,
        bit_width: int = 0,
        endian: str = "unknown",
        entry_point: int = 0,
    ):
        """初始化二进制文件信息

        Args:
            file_path: 二进制文件路径
            binary_type: 二进制文件类型
            arch: 架构类型
            bit_width: 位宽(32/64)
            endian: 字节序(little/big)
            entry_point: 入口点地址
        """
        self.file_path = file_path
        self.file_name = os.path.basename(file_path)
        self.binary_type = binary_type
        self.arch = arch
        self.bit_width = bit_width
        self.endian = endian
        self.entry_point = entry_point
        self.md5 = None
        self.sha1 = None
        self.sha256 = None
        self.file_size = 0

        # 如果文件存在，计算基本信息
        if os.path.exists(file_path):
            self._compute_basic_info()

    def _compute_basic_info(self) -> None:
        """计算文件的基本信息，如文件大小和哈希值"""
        self.file_size = os.path.getsize(self.file_path)

        # 计算哈希值
        md5_hash = hashlib.md5(usedforsecurity=False)
        sha1_hash = hashlib.sha1(usedforsecurity=False)
        sha256_hash = hashlib.sha256()

        with open(self.file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                md5_hash.update(chunk)
                sha1_hash.update(chunk)
                sha256_hash.update(chunk)

        self.md5 = md5_hash.hexdigest()
        self.sha1 = sha1_hash.hexdigest()
        self.sha256 = sha256_hash.hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        """将文件信息转换为字典

        Returns:
            包含文件信息的字典
        """
        return {
            "file_path": self.file_path,
            "file_name": self.file_name,
            "binary_type": self.binary_type.name,
            "arch": self.arch.name,
            "bit_width": self.bit_width,
            "endian": self.endian,
            "entry_point": self.entry_point,
            "file_size": self.file_size,
            "md5": self.md5,
            "sha1": self.sha1,
            "sha256": self.sha256,
        }


class BinarySection:
    """二进制文件段信息类"""

    def __init__(self, name: str, address: int, size: int, offset: int, permissions: str) -> None:
        """初始化段信息

        Args:
            name: 段名称
            address: 段虚拟地址
            size: 段大小
            offset: 段文件偏移
            permissions: 段权限(rwx)
        """
        self.name = name
        self.address = address
        self.size = size
        self.offset = offset
        self.permissions = permissions
        self.entropy = 0.0  # 熵值，用于检测混淆/加密

    def to_dict(self) -> Dict[str, Any]:
        """将段信息转换为字典

        Returns:
            包含段信息的字典
        """
        return {
            "name": self.name,
            "address": self.address,
            "size": self.size,
            "offset": self.offset,
            "permissions": self.permissions,
            "entropy": self.entropy,
        }


class BinarySymbol:
    """二进制文件符号信息类"""

    def __init__(
        self,
        name: str,
        address: int,
        size: int = 0,
        type: str = "UNKNOWN",
        binding: str = "UNKNOWN",
        section: str = "UNKNOWN",
    ):
        """初始化符号信息

        Args:
            name: 符号名称
            address: 符号地址
            size: 符号大小
            type: 符号类型(FUNC, OBJECT等)
            binding: 符号绑定(GLOBAL, LOCAL等)
            section: 所属段名称
        """
        self.name = name
        self.address = address
        self.size = size
        self.type = type
        self.binding = binding
        self.section = section

    def to_dict(self) -> Dict[str, Any]:
        """将符号信息转换为字典

        Returns:
            包含符号信息的字典
        """
        return {
            "name": self.name,
            "address": self.address,
            "size": self.size,
            "type": self.type,
            "binding": self.binding,
            "section": self.section,
        }


class BinaryImport:
    """二进制文件导入信息类"""

    def __init__(self, name: str, library: str = "", address: int = 0) -> None:
        """初始化导入信息

        Args:
            name: 导入函数名称
            library: 所属库名称
            address: 导入地址(如果有)
        """
        self.name = name
        self.library = library
        self.address = address

    def to_dict(self) -> Dict[str, Any]:
        """将导入信息转换为字典

        Returns:
            包含导入信息的字典
        """
        return {"name": self.name, "library": self.library, "address": self.address}


class BinaryExport:
    """二进制文件导出信息类"""

    def __init__(self, name: str, address: int, ordinal: int = 0) -> None:
        """初始化导出信息

        Args:
            name: 导出函数名称
            address: 导出地址
            ordinal: 序号(PE格式特有)
        """
        self.name = name
        self.address = address
        self.ordinal = ordinal

    def to_dict(self) -> Dict[str, Any]:
        """将导出信息转换为字典

        Returns:
            包含导出信息的字典
        """
        return {"name": self.name, "address": self.address, "ordinal": self.ordinal}


class BinaryString:
    """二进制文件中提取的字符串类"""

    def __init__(self, value: str, address: int = 0, encoding: str = "unknown") -> None:
        """初始化字符串信息

        Args:
            value: 字符串值
            address: 字符串在文件中的地址
            encoding: 字符串编码(utf-8, utf-16等)
        """
        self.value = value
        self.address = address
        self.encoding = encoding
        self.classification = ""  # 字符串分类(URL, 路径, 命令等)

    def to_dict(self) -> Dict[str, Any]:
        """将字符串信息转换为字典

        Returns:
            包含字符串信息的字典
        """
        return {
            "value": self.value,
            "address": self.address,
            "encoding": self.encoding,
            "classification": self.classification,
        }


class BinaryAnalysisResult:
    """二进制分析结果基类"""

    def __init__(self, binary_info: BinaryInfo) -> None:
        """初始化分析结果

        Args:
            binary_info: 二进制文件基本信息
        """
        self.binary_info = binary_info
        self.sections: List[BinarySection] = []
        self.symbols: List[BinarySymbol] = []
        self.imports: List[BinaryImport] = []
        self.exports: List[BinaryExport] = []
        self.strings: List[BinaryString] = []
        self.suspicious_features: List[Dict[str, Any]] = []
        self.format_specific_info: Dict[str, Any] = {}
        self.common_analysis: Dict[str, Any] = {}  # 通用分析结果

    def to_dict(self) -> Dict[str, Any]:
        """将分析结果转换为字典

        Returns:
            包含完整分析结果的字典
        """
        result = {
            "binary_info": self.binary_info.to_dict(),
            "sections": [section.to_dict() for section in self.sections],
            "symbols": [symbol.to_dict() for symbol in self.symbols],
            "imports": [imp.to_dict() for imp in self.imports],
            "exports": [exp.to_dict() for exp in self.exports],
            "strings": [string.to_dict() for string in self.strings],
            "suspicious_features": self.suspicious_features,
            "format_specific_info": self.format_specific_info,
        }

        # 添加通用分析结果(如果有)
        if hasattr(self, "common_analysis") and self.common_analysis:
            result["common_analysis"] = self.common_analysis

        return result


class BinaryFormatAnalyzer(ABC):
    """二进制格式分析器抽象基类"""

    @abstractmethod
    def can_analyze(self, file_path: str) -> bool:
        """检查当前分析器是否能分析给定的文件

        Args:
            file_path: 二进制文件路径

        Returns:
            如果能分析则返回True，否则返回False
        """
        pass

    @abstractmethod
    def get_binary_info(self, file_path: str) -> BinaryInfo:
        """获取二进制文件的基本信息

        Args:
            file_path: 二进制文件路径

        Returns:
            二进制文件的基本信息
        """
        pass

    @abstractmethod
    def analyze(
        self, file_path: str, analysis_options: Dict[str, Any] = None
    ) -> BinaryAnalysisResult:
        """分析二进制文件

        Args:
            file_path: 二进制文件路径
            analysis_options: 分析选项

        Returns:
            二进制分析结果
        """
        pass

    @abstractmethod
    def extract_sections(self, file_path: str) -> List[BinarySection]:
        """提取二进制文件的段信息

        Args:
            file_path: 二进制文件路径

        Returns:
            段信息列表
        """
        pass

    @abstractmethod
    def extract_symbols(self, file_path: str) -> List[BinarySymbol]:
        """提取二进制文件的符号信息

        Args:
            file_path: 二进制文件路径

        Returns:
            符号信息列表
        """
        pass

    @abstractmethod
    def extract_imports(self, file_path: str) -> List[BinaryImport]:
        """提取二进制文件的导入信息

        Args:
            file_path: 二进制文件路径

        Returns:
            导入信息列表
        """
        pass

    @abstractmethod
    def extract_exports(self, file_path: str) -> List[BinaryExport]:
        """提取二进制文件的导出信息

        Args:
            file_path: 二进制文件路径

        Returns:
            导出信息列表
        """
        pass

    @abstractmethod
    def extract_strings(self, file_path: str) -> List[BinaryString]:
        """提取二进制文件的字符串信息

        Args:
            file_path: 二进制文件路径

        Returns:
            字符串信息列表
        """
        pass

    @abstractmethod
    def check_security_features(self, file_path: str) -> Dict[str, Any]:
        """检查二进制文件的安全特性

        Args:
            file_path: 二进制文件路径

        Returns:
            安全特性检查结果
        """
        pass


class BinaryAnalyzerFactory:
    """二进制分析器工厂类"""

    def __init__(self) -> None:
        """初始化工厂"""
        self.analyzers: List[BinaryFormatAnalyzer] = []

    def register_analyzer(self, analyzer: BinaryFormatAnalyzer) -> None:
        """注册二进制分析器

        Args:
            analyzer: 二进制分析器实例
        """
        self.analyzers.append(analyzer)
        logger.info(f"注册分析器: {analyzer.__class__.__name__}")

    def get_analyzer(self, file_path: str) -> Optional[BinaryFormatAnalyzer]:
        """获取适合分析给定文件的分析器

        Args:
            file_path: 二进制文件路径

        Returns:
            适合的分析器实例，如果没有找到则返回None
        """
        for analyzer in self.analyzers:
            if analyzer.can_analyze(file_path):
                logger.debug(f"使用分析器 {analyzer.__class__.__name__} 分析 {file_path}")
                return analyzer

        logger.warning(f"未找到适合分析 {file_path} 的分析器")
        return None

    def analyze(
        self, file_path: str, analysis_options: Dict[str, Any] = None
    ) -> Optional[BinaryAnalysisResult]:
        """分析二进制文件

        Args:
            file_path: 二进制文件路径
            analysis_options: 分析选项

        Returns:
            二进制分析结果，如果分析失败则返回None
        """
        analyzer = self.get_analyzer(file_path)
        if analyzer:
            try:
                return analyzer.analyze(file_path, analysis_options)
            except Exception as e:
                logger.error(f"分析 {file_path} 时出错: {e!s}")
                import traceback

                logger.debug(traceback.format_exc())
                return None

        return None


# 创建全局工厂实例
binary_analyzer_factory = BinaryAnalyzerFactory()
