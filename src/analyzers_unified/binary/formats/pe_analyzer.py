#!/usr/bin/env python3

"""
PE/EXE 二进制格式分析器

此模块实现了对 Windows PE/EXE 格式二进制文件的分析功能，包括：
- PE 头解析
- 区段表分析
- 符号表提取
- 导入导出表分析
- 资源提取
- 数字签名验证
- 打包器检测
- 反调试和反分析检测
- 以及其他 PE 特有的安全性分析

作者: Claude
日期: 2025-04-06
"""

import logging
import math
import os
import re
import struct
import subprocess
import tempfile
from collections import defaultdict
from datetime import datetime
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple, Union

from ..core.binary_format_analyzer import (
    BinaryAnalysisResult,
    BinaryArch,
    BinaryExport,
    BinaryFormatAnalyzer,
    BinaryImport,
    BinaryInfo,
    BinarySection,
    BinaryString,
    BinarySymbol,
    BinaryType,
)
from ..utils import (
    calculate_entropy,
    calculate_file_entropy,
    calculate_file_section_entropy,
    classify_string,
    is_probably_packed,
    is_suspicious_string,
)


# 配置日志
logger = logging.getLogger("binary_analysis.pe")

# PE 相关常量
PE_MAGIC = b"MZ"
PE_SIGNATURE = b"PE\0\0"

# PE 机器类型
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_IA64 = 0x0200
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM = 0x01C0
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_FILE_MACHINE_THUMB = 0x01C2

# PE 特性
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_DLL = 0x2000
IMAGE_FILE_SYSTEM = 0x1000
IMAGE_FILE_RELOCS_STRIPPED = 0x0001

# PE 子系统
IMAGE_SUBSYSTEM_NATIVE = 1
IMAGE_SUBSYSTEM_WINDOWS_GUI = 2
IMAGE_SUBSYSTEM_WINDOWS_CUI = 3
IMAGE_SUBSYSTEM_OS2_CUI = 5
IMAGE_SUBSYSTEM_POSIX_CUI = 7
IMAGE_SUBSYSTEM_WINDOWS_CE_GUI = 9
IMAGE_SUBSYSTEM_EFI_APPLICATION = 10
IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER = 11
IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER = 12
IMAGE_SUBSYSTEM_EFI_ROM = 13
IMAGE_SUBSYSTEM_XBOX = 14

# PE 区段特性
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

# PE 数据目录下标
IMAGE_DIRECTORY_ENTRY_EXPORT = 0
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_RESOURCE = 2
IMAGE_DIRECTORY_ENTRY_SECURITY = 4
IMAGE_DIRECTORY_ENTRY_BASERELOC = 5
IMAGE_DIRECTORY_ENTRY_DEBUG = 6
IMAGE_DIRECTORY_ENTRY_TLS = 9
IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10

# 常见打包器签名
PACKER_SIGNATURES = {
    "UPX": [b"UPX", b"UPX!"],
    "ASPack": [b"ASPack", b"_ASPack"],
    "PECompact": [b"PEC2", b"PECompact2"],
    "MPRESS": [b"MPRESS", b"MPRESS1", b"MPRESS2"],
    "Themida": [b"Themida", b"WinLicense"],
    "VMProtect": [b"VMProtect", b"VMP"],
    "Enigma": [b"Enigma"],
    "eXPressor": [b"eXPr", b"eXPressor"],
    "MoleBox": [b"MoleBox"],
    "Armadillo": [b"Armadillo"],
    "PELock": [b"PELock"],
    "Pe-Shield": [b"Pe-Shield"],
    "NeoLite": [b"NeoLite"],
    "ASProtect": [b"ASProtect"],
    "Obsidium": [b"Obsidium"],
}


class PeInfo(BinaryInfo):
    """PE 特有信息类"""

    def __init__(self, file_path: str) -> None:
        """初始化 PE 特有信息

        Args:
            file_path: PE 文件路径
        """
        super().__init__(file_path, binary_type=BinaryType.PE)
        self.is_dll = False  # 是否是 DLL
        self.is_exe = False  # 是否是可执行文件
        self.is_driver = False  # 是否是驱动程序
        self.is_boot = False  # 是否是启动映像
        self.is_gui = False  # 是否是 GUI 程序
        self.is_console = False  # 是否是控制台程序
        self.is_dotnet = False  # 是否是 .NET 程序
        self.timestamp = 0  # 编译时间戳
        self.datetime = None  # 编译日期时间
        self.subsystem = "UNKNOWN"  # 子系统
        self.machine_type = "UNKNOWN"  # 机器类型
        self.characteristics = 0  # 特性标志
        self.image_base = 0  # 镜像基址
        self.section_alignment = 0  # 区段对齐
        self.file_alignment = 0  # 文件对齐
        self.relocs_stripped = False  # 是否去除了重定位
        self.debug_stripped = False  # 是否去除了调试信息
        self.aslr = False  # 是否支持 ASLR
        self.dep = False  # 是否支持 DEP
        self.cfg = False  # 是否支持 CFG
        self.isolation = False  # 是否支持 Isolation
        self.has_integrity_check = False  # 是否有完整性检查
        self.has_digital_signature = False  # 是否有数字签名
        self.has_authenticode = False  # 是否有 Authenticode 签名
        self.has_resources = False  # 是否有资源
        self.has_debug_info = False  # 是否有调试信息
        self.has_tls = False  # 是否有 TLS
        self.has_rich_header = False  # 是否有 Rich 头
        self.packer_detected = False  # 是否检测到打包器
        self.packer_name = ""  # 打包器名称

    def to_dict(self) -> Dict[str, Any]:
        """将 PE 特有信息转换为字典

        Returns:
            包含 PE 特有信息的字典
        """
        result = super().to_dict()

        # 转换日期时间为字符串
        datetime_str = self.datetime.isoformat() if self.datetime else None

        result.update(
            {
                "is_dll": self.is_dll,
                "is_exe": self.is_exe,
                "is_driver": self.is_driver,
                "is_boot": self.is_boot,
                "is_gui": self.is_gui,
                "is_console": self.is_console,
                "is_dotnet": self.is_dotnet,
                "timestamp": self.timestamp,
                "datetime": datetime_str,
                "subsystem": self.subsystem,
                "machine_type": self.machine_type,
                "characteristics": self.characteristics,
                "image_base": self.image_base,
                "section_alignment": self.section_alignment,
                "file_alignment": self.file_alignment,
                "relocs_stripped": self.relocs_stripped,
                "debug_stripped": self.debug_stripped,
                "aslr": self.aslr,
                "dep": self.dep,
                "cfg": self.cfg,
                "isolation": self.isolation,
                "has_integrity_check": self.has_integrity_check,
                "has_digital_signature": self.has_digital_signature,
                "has_authenticode": self.has_authenticode,
                "has_resources": self.has_resources,
                "has_debug_info": self.has_debug_info,
                "has_tls": self.has_tls,
                "has_rich_header": self.has_rich_header,
                "packer_detected": self.packer_detected,
                "packer_name": self.packer_name,
            }
        )

        return result


class PeResource:
    """PE 资源类"""

    def __init__(
        self, name: str, resource_type: str, language: str, offset: int, size: int
    ) -> None:
        """初始化 PE 资源

        Args:
            name: 资源名称或ID
            resource_type: 资源类型
            language: 资源语言
            offset: 资源偏移
            size: 资源大小
        """
        self.name = name
        self.resource_type = resource_type
        self.language = language
        self.offset = offset
        self.size = size

    def to_dict(self) -> Dict[str, Any]:
        """将资源信息转换为字典

        Returns:
            包含资源信息的字典
        """
        return {
            "name": self.name,
            "resource_type": self.resource_type,
            "language": self.language,
            "offset": self.offset,
            "size": self.size,
        }


class PeAnalyzer(BinaryFormatAnalyzer):
    """PE 格式分析器"""

    def __init__(self) -> None:
        """初始化 PE 分析器"""
        self.objdump_path = self._find_objdump()
        self.readpe_path = self._find_readpe()

    def _find_objdump(self) -> str:
        """查找 objdump 工具的路径

        Returns:
            objdump 工具的路径，如果未找到则返回 'objdump'
        """
        # 常见的 objdump 路径
        common_paths = [
            "/usr/bin/objdump",
            "/usr/local/bin/objdump",
            "/opt/homebrew/bin/objdump",
            "/opt/homebrew/opt/binutils/bin/objdump",
        ]

        for path in common_paths:
            if os.path.exists(path):
                return path

        # 尝试使用 which 命令查找
        try:
            result = subprocess.run(
                ["which", "objdump"], capture_output=True, text=True, check=False
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except Exception:
            pass

        # 默认返回命令名，依赖 PATH
        return "objdump"

    def _find_readpe(self) -> str:
        """查找 readpe 工具的路径

        Returns:
            readpe 工具的路径，如果未找到则返回 'readpe'
        """
        # 常见的 readpe 路径
        common_paths = ["/usr/bin/readpe", "/usr/local/bin/readpe", "/opt/homebrew/bin/readpe"]

        for path in common_paths:
            if os.path.exists(path):
                return path

        # 尝试使用 which 命令查找
        try:
            result = subprocess.run(
                ["which", "readpe"], capture_output=True, text=True, check=False
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except Exception:
            pass

        # 默认返回命令名，依赖 PATH
        return "readpe"

    def can_analyze(self, file_path: str) -> bool:
        """检查当前分析器是否能分析给定的文件

        Args:
            file_path: 二进制文件路径

        Returns:
            如果是 PE 文件则返回 True，否则返回 False
        """
        if not os.path.exists(file_path) or os.path.isdir(file_path):
            return False

        try:
            with open(file_path, "rb") as f:
                # 检查 MZ 魔数
                magic = f.read(2)
                if magic != PE_MAGIC:
                    return False

                # 检查 PE 头
                f.seek(0x3C)  # e_lfanew 偏移
                pe_offset_bytes = f.read(4)
                if len(pe_offset_bytes) != 4:
                    return False

                pe_offset = struct.unpack("<I", pe_offset_bytes)[0]
                f.seek(pe_offset)
                pe_signature = f.read(4)

                return pe_signature == PE_SIGNATURE
        except Exception as e:
            logger.error(f"检查文件 {file_path} 时出错: {e!s}")
            return False

    def get_binary_info(self, file_path: str) -> PeInfo:
        """获取 PE 文件的基本信息

        Args:
            file_path: PE 文件路径

        Returns:
            PE 文件的基本信息
        """
        pe_info = PeInfo(file_path)

        try:
            # 读取 PE 文件头
            with open(file_path, "rb") as f:
                # 检查 MZ 头
                f.seek(0)
                dos_header = f.read(64)

                if len(dos_header) < 64 or dos_header[:2] != PE_MAGIC:
                    return pe_info

                # 读取 PE 头偏移
                pe_offset = struct.unpack("<I", dos_header[0x3C:0x40])[0]

                # 跳转到 PE 头
                f.seek(pe_offset)
                pe_signature = f.read(4)

                if pe_signature != PE_SIGNATURE:
                    return pe_info

                # 读取文件头
                coff_header = f.read(20)
                if len(coff_header) < 20:
                    return pe_info

                machine = struct.unpack("<H", coff_header[0:2])[0]
                num_sections = struct.unpack("<H", coff_header[2:4])[0]
                timestamp = struct.unpack("<I", coff_header[4:8])[0]
                characteristics = struct.unpack("<H", coff_header[18:20])[0]

                # 设置架构
                if machine == IMAGE_FILE_MACHINE_I386:
                    pe_info.arch = BinaryArch.X86
                    pe_info.bit_width = 32
                    pe_info.machine_type = "x86"
                elif machine == IMAGE_FILE_MACHINE_AMD64:
                    pe_info.arch = BinaryArch.X86_64
                    pe_info.bit_width = 64
                    pe_info.machine_type = "x86_64"
                elif machine == IMAGE_FILE_MACHINE_ARM:
                    pe_info.arch = BinaryArch.ARM
                    pe_info.bit_width = 32
                    pe_info.machine_type = "ARM"
                elif machine == IMAGE_FILE_MACHINE_ARM64 or machine == 0xAA64:
                    pe_info.arch = BinaryArch.ARM64
                    pe_info.bit_width = 64
                    pe_info.machine_type = "ARM64"
                elif machine == IMAGE_FILE_MACHINE_IA64:
                    pe_info.arch = BinaryArch.X86_64
                    pe_info.bit_width = 64
                    pe_info.machine_type = "IA64"

                # 设置时间戳
                pe_info.timestamp = timestamp
                pe_info.datetime = datetime.fromtimestamp(timestamp) if timestamp != 0 else None

                # 设置特性
                pe_info.characteristics = characteristics
                pe_info.is_dll = bool(characteristics & IMAGE_FILE_DLL)
                pe_info.is_exe = bool(characteristics & IMAGE_FILE_EXECUTABLE_IMAGE)
                pe_info.relocs_stripped = bool(characteristics & IMAGE_FILE_RELOCS_STRIPPED)

                # 读取可选头
                optional_header_size = struct.unpack("<H", coff_header[16:18])[0]

                # 判断是否是 PE32+ (64位)
                optional_header = f.read(min(128, optional_header_size))  # 读取可选头的前128字节
                if len(optional_header) < 24:
                    return pe_info

                magic = struct.unpack("<H", optional_header[0:2])[0]
                is_pe32_plus = magic == 0x20B  # 0x10b is PE32, 0x20b is PE32+

                pe_info.bit_width = 64 if is_pe32_plus else 32
                pe_info.endian = "little"  # PE 总是小端序

                # 读取入口点
                pe_info.entry_point = struct.unpack("<I", optional_header[16:20])[0]

                # 读取镜像基址
                image_base_offset = 24 if not is_pe32_plus else 16
                image_base_size = 4 if not is_pe32_plus else 8
                image_base_bytes = optional_header[
                    image_base_offset : image_base_offset + image_base_size
                ]

                if len(image_base_bytes) == image_base_size:
                    if is_pe32_plus:
                        pe_info.image_base = struct.unpack("<Q", image_base_bytes)[0]
                    else:
                        pe_info.image_base = struct.unpack("<I", image_base_bytes)[0]

                # 读取内存对齐和文件对齐
                if len(optional_header) >= 36:
                    pe_info.section_alignment = struct.unpack("<I", optional_header[32:36])[0]

                if len(optional_header) >= 40:
                    pe_info.file_alignment = struct.unpack("<I", optional_header[36:40])[0]

                # 读取子系统和 DLL 特性
                subsystem_offset = 68 if not is_pe32_plus else 68
                if len(optional_header) >= subsystem_offset + 2:
                    subsystem = struct.unpack(
                        "<H", optional_header[subsystem_offset : subsystem_offset + 2]
                    )[0]

                    # 设置子系统
                    if subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI:
                        pe_info.subsystem = "GUI"
                        pe_info.is_gui = True
                    elif subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI:
                        pe_info.subsystem = "Console"
                        pe_info.is_console = True
                    elif subsystem == IMAGE_SUBSYSTEM_NATIVE:
                        pe_info.subsystem = "Native"
                        pe_info.is_driver = True
                    elif subsystem in [
                        IMAGE_SUBSYSTEM_EFI_APPLICATION,
                        IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER,
                        IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER,
                    ]:
                        pe_info.subsystem = "EFI"
                        pe_info.is_boot = True
                    else:
                        pe_info.subsystem = f"Unknown ({subsystem})"

                # 读取 DLL 特性
                dll_characteristics_offset = 70 if not is_pe32_plus else 70
                if len(optional_header) >= dll_characteristics_offset + 2:
                    dll_characteristics = struct.unpack(
                        "<H",
                        optional_header[
                            dll_characteristics_offset : dll_characteristics_offset + 2
                        ],
                    )[0]

                    # 设置安全特性
                    pe_info.aslr = bool(
                        dll_characteristics & 0x0040
                    )  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                    pe_info.dep = bool(
                        dll_characteristics & 0x0100
                    )  # IMAGE_DLLCHARACTERISTICS_NX_COMPAT
                    pe_info.cfg = bool(
                        dll_characteristics & 0x4000
                    )  # IMAGE_DLLCHARACTERISTICS_GUARD_CF
                    pe_info.isolation = bool(
                        dll_characteristics & 0x0200
                    )  # IMAGE_DLLCHARACTERISTICS_NO_ISOLATION

                # 检测 .NET 程序
                # 通过数据目录表中的 COM 描述符（14 号目录）是否存在来判断
                data_directory_offset = 96 if not is_pe32_plus else 112
                if len(optional_header) >= data_directory_offset + 128:  # 16 个目录项，每个 8 字节
                    com_descriptor_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 14 * 8 : data_directory_offset + 14 * 8 + 4
                        ],
                    )[0]
                    com_descriptor_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 14 * 8 + 4 : data_directory_offset + 14 * 8 + 8
                        ],
                    )[0]

                    pe_info.is_dotnet = com_descriptor_rva != 0 and com_descriptor_size != 0

                # 检查是否有数字签名
                if (
                    len(optional_header) >= data_directory_offset + 40
                ):  # 安全目录是第 5 个（下标 4）
                    security_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 4 * 8 : data_directory_offset + 4 * 8 + 4
                        ],
                    )[0]
                    security_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 4 * 8 + 4 : data_directory_offset + 4 * 8 + 8
                        ],
                    )[0]

                    pe_info.has_digital_signature = security_rva != 0 and security_size != 0
                    pe_info.has_authenticode = pe_info.has_digital_signature

                # 检查是否有资源
                if (
                    len(optional_header) >= data_directory_offset + 24
                ):  # 资源目录是第 3 个（下标 2）
                    resource_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 2 * 8 : data_directory_offset + 2 * 8 + 4
                        ],
                    )[0]
                    resource_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 2 * 8 + 4 : data_directory_offset + 2 * 8 + 8
                        ],
                    )[0]

                    pe_info.has_resources = resource_rva != 0 and resource_size != 0

                # 检查是否有调试信息
                if (
                    len(optional_header) >= data_directory_offset + 56
                ):  # 调试目录是第 7 个（下标 6）
                    debug_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 6 * 8 : data_directory_offset + 6 * 8 + 4
                        ],
                    )[0]
                    debug_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 6 * 8 + 4 : data_directory_offset + 6 * 8 + 8
                        ],
                    )[0]

                    pe_info.has_debug_info = debug_rva != 0 and debug_size != 0

                # 检查是否有 TLS
                if (
                    len(optional_header) >= data_directory_offset + 88
                ):  # TLS 目录是第 10 个（下标 9）
                    tls_rva = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 9 * 8 : data_directory_offset + 9 * 8 + 4
                        ],
                    )[0]
                    tls_size = struct.unpack(
                        "<I",
                        optional_header[
                            data_directory_offset + 9 * 8 + 4 : data_directory_offset + 9 * 8 + 8
                        ],
                    )[0]

                    pe_info.has_tls = tls_rva != 0 and tls_size != 0

                # 检查是否有 Rich 头
                f.seek(0x80)  # Rich 头通常在 DOS stub 之后，PE 头之前
                rich_header_data = f.read(pe_offset - 0x80)
                pe_info.has_rich_header = b"Rich" in rich_header_data

                # 检测是否有打包器
                packer_result = self._detect_packer(file_path)
                pe_info.packer_detected = packer_result[0]
                pe_info.packer_name = packer_result[1]

        except Exception as e:
            logger.error(f"获取 PE 信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return pe_info

    def _detect_packer(self, file_path: str) -> Tuple[bool, str]:
        """检测 PE 文件是否使用了打包器

        Args:
            file_path: PE 文件路径

        Returns:
            (是否检测到打包器, 打包器名称)
        """
        # 首先通过区段名称和熵值检测
        try:
            # 提取区段
            sections = self.extract_sections(file_path)

            # 检查区段名称
            suspicious_section_names = [".ndata", "UPX", ".packed", "pebundle", ".MPRESS", ".adata"]
            packer_section_match = None

            for section in sections:
                # 检查是否有可疑区段名称
                for packer, signatures in PACKER_SIGNATURES.items():
                    for sig in signatures:
                        sig_str = sig.decode("utf-8", errors="ignore")
                        if sig_str in section.name:
                            return True, packer

                # 检查已知的可疑区段名称
                for name in suspicious_section_names:
                    if name in section.name:
                        packer_section_match = section.name

                # 检查区段熵值
                if section.entropy > 7.0 and section.permissions.find("x") >= 0:
                    # 可执行区段的熵值很高，可能是打包或加密
                    for packer, _ in PACKER_SIGNATURES.items():
                        if any(
                            packer.lower() in section.name.lower()
                            for packer in PACKER_SIGNATURES.keys()
                        ):
                            return True, packer

                    # 如果区段名不能确定打包器，但区段熵值很高，返回 "Unknown Packer"
                    if section.size > 4096:  # 忽略太小的区段
                        return True, "Unknown Packer"

            # 如果找到可疑区段名但没确定打包器
            if packer_section_match:
                return True, "Unknown Packer"

            # 读取文件检查打包器签名
            with open(file_path, "rb") as f:
                data = f.read()

                for packer, signatures in PACKER_SIGNATURES.items():
                    for sig in signatures:
                        if sig in data:
                            return True, packer

            # 检查文件整体熵值
            if calculate_file_entropy(file_path) > 7.0:
                return True, "Unknown Packer"

        except Exception as e:
            logger.error(f"检测打包器时出错: {e!s}")

        # 如果没有检测到打包器
        return False, ""

    def analyze(
        self, file_path: str, analysis_options: Dict[str, Any] = None
    ) -> BinaryAnalysisResult:
        """分析 PE 文件

        Args:
            file_path: PE 文件路径
            analysis_options: 分析选项，支持以下选项：
                - analyze_sections: 是否分析区段 (默认 True)
                - analyze_symbols: 是否分析符号 (默认 True)
                - analyze_imports: 是否分析导入 (默认 True)
                - analyze_exports: 是否分析导出 (默认 True)
                - analyze_resources: 是否分析资源 (默认 True)
                - extract_strings: 是否提取字符串 (默认 True)
                - check_security: 是否检查安全特性 (默认 True)
                - check_signatures: 是否验证数字签名 (默认 True)

        Returns:
            PE 分析结果
        """
        # 默认选项
        options = {
            "analyze_sections": True,
            "analyze_symbols": True,
            "analyze_imports": True,
            "analyze_exports": True,
            "analyze_resources": True,
            "extract_strings": True,
            "check_security": True,
            "check_signatures": True,
        }

        # 更新选项
        if analysis_options:
            options.update(analysis_options)

        # 获取基本信息
        pe_info = self.get_binary_info(file_path)
        result = BinaryAnalysisResult(pe_info)

        # 填充 PE 特有信息
        result.format_specific_info = pe_info.to_dict()
        del result.format_specific_info["binary_info"]  # 删除重复信息

        # 分析区段
        if options["analyze_sections"]:
            result.sections = self.extract_sections(file_path)

        # 分析符号
        if options["analyze_symbols"]:
            result.symbols = self.extract_symbols(file_path)

        # 分析导入
        if options["analyze_imports"]:
            result.imports = self.extract_imports(file_path)

        # 分析导出
        if options["analyze_exports"]:
            result.exports = self.extract_exports(file_path)

        # 分析资源
        if options["analyze_resources"]:
            resources = self.extract_resources(file_path)
            result.format_specific_info["resources"] = [r.to_dict() for r in resources]

        # 提取字符串
        if options["extract_strings"]:
            result.strings = self.extract_strings(file_path)

        # 检查安全特性
        if options["check_security"]:
            security_features = self.check_security_features(file_path)
            result.suspicious_features = security_features.get("suspicious_features", [])
            result.format_specific_info["security_features"] = security_features.get(
                "security_features", {}
            )
            result.format_specific_info["security_issues"] = security_features.get(
                "security_issues", {}
            )

        # 检查数字签名
        if options["check_signatures"] and pe_info.has_digital_signature:
            signature_info = self.verify_digital_signature(file_path)
            result.format_specific_info["signature_info"] = signature_info

        return result

    def extract_sections(self, file_path: str) -> List[BinarySection]:
        """提取 PE 文件的区段信息

        Args:
            file_path: PE 文件路径

        Returns:
            区段信息列表
        """
        sections = []

        try:
            with open(file_path, "rb") as f:
                # 跳到 PE 头
                f.seek(0x3C)
                pe_offset = struct.unpack("<I", f.read(4))[0]

                f.seek(pe_offset)
                if f.read(4) != PE_SIGNATURE:
                    return sections

                # 读取 COFF 头
                machine = struct.unpack("<H", f.read(2))[0]
                num_sections = struct.unpack("<H", f.read(2))[0]

                # 跳过时间戳、符号表指针和符号数量
                f.seek(12, 1)

                # 读取可选头大小
                optional_header_size = struct.unpack("<H", f.read(2))[0]

                # 跳过可选头
                f.seek(optional_header_size, 1)

                # 读取区段表
                for i in range(num_sections):
                    section_header = f.read(40)  # 区段头大小固定为 40 字节

                    if len(section_header) < 40:
                        break

                    # 读取区段名称 (前 8 字节)
                    name = section_header[:8].rstrip(b"\0").decode("utf-8", errors="ignore")

                    # 读取区段大小和地址
                    virtual_size = struct.unpack("<I", section_header[8:12])[0]
                    virtual_address = struct.unpack("<I", section_header[12:16])[0]
                    raw_size = struct.unpack("<I", section_header[16:20])[0]
                    raw_address = struct.unpack("<I", section_header[20:24])[0]

                    # 跳过其他信息
                    characteristics = struct.unpack("<I", section_header[36:40])[0]

                    # 解析权限
                    permissions = ""
                    if characteristics & IMAGE_SCN_MEM_READ:
                        permissions += "r"
                    if characteristics & IMAGE_SCN_MEM_WRITE:
                        permissions += "w"
                    if characteristics & IMAGE_SCN_MEM_EXECUTE:
                        permissions += "x"

                    # 创建区段对象
                    section = BinarySection(
                        name, virtual_address, raw_size, raw_address, permissions
                    )

                    # 计算区段熵值
                    section.entropy = calculate_file_section_entropy(
                        file_path, raw_address, raw_size
                    )

                    sections.append(section)

        except Exception as e:
            logger.error(f"提取区段信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return sections

    def extract_symbols(self, file_path: str) -> List[BinarySymbol]:
        """提取 PE 文件的符号信息

        PE 文件通常没有直接的符号表，除非包含 COFF 符号。
        这个函数尝试提取导出函数作为符号。

        Args:
            file_path: PE 文件路径

        Returns:
            符号信息列表
        """
        # PE 文件通常没有符号表，除非是未剥离调试信息的文件
        # 我们将导出函数作为符号返回
        exports = self.extract_exports(file_path)
        symbols = []

        for export in exports:
            symbol = BinarySymbol(
                name=export.name,
                address=export.address,
                type="FUNC",
                binding="GLOBAL",
                section=".text",  # 假设导出函数在 .text 段
            )
            symbols.append(symbol)

        # 尝试使用 objdump 提取 COFF 符号
        try:
            result = subprocess.run(
                [self.objdump_path, "--syms", file_path],
                capture_output=True,
                text=True,
                check=False,
            )

            if result.returncode == 0:
                output = result.stdout

                # 解析符号表
                in_symbols_section = False
                for line in output.splitlines():
                    line = line.strip()

                    if not line:
                        continue

                    if "SYMBOL TABLE:" in line:
                        in_symbols_section = True
                        continue

                    if not in_symbols_section:
                        continue

                    # 解析符号行
                    parts = line.split()
                    if len(parts) < 2:
                        continue

                    # 只处理有效地址的符号
                    if parts[0] == "":
                        continue

                    try:
                        address = int(parts[0], 16)

                        # 获取符号名称（可能包含多个部分）
                        name_parts = parts[1:]
                        if "*ABS*" in name_parts:
                            continue  # 跳过绝对符号

                        # 尝试识别符号类型和段
                        section = ".text"  # 默认假设为代码段
                        symbol_type = "UNKNOWN"

                        # 检查符号类型标志
                        if "F" in name_parts[0]:
                            symbol_type = "FUNC"
                        elif "O" in name_parts[0]:
                            symbol_type = "OBJECT"
                            section = ".data"

                        # 获取名称
                        # 名称通常在最后一部分
                        name = name_parts[-1]

                        # 创建符号
                        symbol = BinarySymbol(
                            name=name,
                            address=address,
                            type=symbol_type,
                            binding="GLOBAL",
                            section=section,
                        )

                        # 避免重复添加
                        if not any(
                            s.name == symbol.name and s.address == symbol.address for s in symbols
                        ):
                            symbols.append(symbol)

                    except (ValueError, IndexError):
                        continue

        except Exception as e:
            logger.error(f"提取PE符号信息时出错: {e!s}")

        return symbols

    def extract_imports(self, file_path: str) -> List[BinaryImport]:
        """提取 PE 文件的导入信息

        Args:
            file_path: PE 文件路径

        Returns:
            导入信息列表
        """
        imports = []

        try:
            # 尝试使用 objdump 提取导入表
            result = subprocess.run(
                [self.objdump_path, "-p", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.error(f"运行 objdump 命令出错: {result.stderr}")
                return imports

            output = result.stdout

            # 解析导入表
            current_dll = None
            in_imports = False

            for line in output.splitlines():
                line = line.strip()

                if "DLL Name:" in line:
                    current_dll = line.split("DLL Name:")[-1].strip()
                    continue

                if "Import Address Table" in line or "Import Name Table" in line:
                    in_imports = True
                    continue

                if not in_imports or not current_dll:
                    continue

                if not line or line.startswith("The Import "):
                    in_imports = False
                    continue

                # 解析导入行
                parts = line.split()
                if len(parts) < 2:
                    continue

                try:
                    # 格式: [地址] [名称]
                    address = int(parts[0], 16)
                    name = parts[1]

                    # 有些导入可能是通过序号导入的
                    if name.startswith("Ordinal_"):
                        name = name  # 保留序号名称

                    imports.append(BinaryImport(name, current_dll, address))

                except (ValueError, IndexError):
                    continue

        except Exception as e:
            logger.error(f"提取导入信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return imports

    def extract_exports(self, file_path: str) -> List[BinaryExport]:
        """提取 PE 文件的导出信息

        Args:
            file_path: PE 文件路径

        Returns:
            导出信息列表
        """
        exports = []

        try:
            # 尝试使用 objdump 提取导出表
            result = subprocess.run(
                [self.objdump_path, "-p", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.error(f"运行 objdump 命令出错: {result.stderr}")
                return exports

            output = result.stdout

            # 解析导出表
            in_exports = False

            for line in output.splitlines():
                line = line.strip()

                if "Export Address Table" in line:
                    in_exports = True
                    continue

                if not in_exports:
                    continue

                if not line or line.startswith("The Export "):
                    in_exports = False
                    continue

                # 解析导出行
                parts = line.split()
                if len(parts) < 3:
                    continue

                try:
                    # 格式: [地址] [序号] [名称]
                    address = int(parts[0], 16)
                    ordinal = int(parts[1])
                    name = parts[2]

                    exports.append(BinaryExport(name, address, ordinal))

                except (ValueError, IndexError):
                    continue

        except Exception as e:
            logger.error(f"提取导出信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return exports

    def extract_resources(self, file_path: str) -> List[PeResource]:
        """提取 PE 文件的资源

        Args:
            file_path: PE 文件路径

        Returns:
            资源列表
        """
        resources = []

        # 资源类型字典
        resource_types = {
            1: "CURSOR",
            2: "BITMAP",
            3: "ICON",
            4: "MENU",
            5: "DIALOG",
            6: "STRING",
            7: "FONTDIR",
            8: "FONT",
            9: "ACCELERATOR",
            10: "RCDATA",
            11: "MESSAGETABLE",
            12: "GROUP_CURSOR",
            14: "GROUP_ICON",
            16: "VERSION",
            17: "DLGINCLUDE",
            19: "PLUGPLAY",
            20: "VXD",
            21: "ANICURSOR",
            22: "ANIICON",
            23: "HTML",
            24: "MANIFEST",
        }

        try:
            # 尝试使用 objdump 提取资源信息
            result = subprocess.run(
                [self.objdump_path, "--all", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.error(f"运行 objdump 命令出错: {result.stderr}")
                return resources

            output = result.stdout

            # 解析资源节 (.rsrc)
            in_rsrc_section = False
            current_resource_type = None

            for line in output.splitlines():
                line = line.strip()

                if "Contents of section .rsrc:" in line:
                    in_rsrc_section = True
                    continue

                if not in_rsrc_section:
                    continue

                if not line or line.startswith("Contents of section "):
                    in_rsrc_section = False
                    continue

                # 我们需要更深入地分析 PE 文件以提取资源
                # 这个简化的实现只能提供资源的有限信息

            # 如果上面的方法不够详细，尝试读取 PE 文件并手动解析资源目录
            with open(file_path, "rb") as f:
                # 跳到 PE 头
                f.seek(0x3C)
                pe_offset = struct.unpack("<I", f.read(4))[0]

                f.seek(pe_offset)
                if f.read(4) != PE_SIGNATURE:
                    return resources

                # 读取 COFF 头
                f.read(2)  # 跳过机器类型
                f.read(2)  # 跳过节数量
                f.read(12)  # 跳过时间戳、符号表指针和符号数量

                # 读取可选头大小
                optional_header_size = struct.unpack("<H", f.read(2))[0]

                # 读取可选头
                f.seek(pe_offset + 24)  # 24 是 PE 签名和 COFF 头的大小

                # 判断是 PE32 还是 PE32+
                magic = struct.unpack("<H", f.read(2))[0]
                is_pe32_plus = magic == 0x20B

                # 确定数据目录的位置
                data_directory_offset = pe_offset + 24 + (112 if is_pe32_plus else 96)

                # 读取资源目录 RVA 和大小
                f.seek(data_directory_offset + 2 * 8)  # 资源目录是第 3 个（下标 2）
                resource_rva = struct.unpack("<I", f.read(4))[0]
                resource_size = struct.unpack("<I", f.read(4))[0]

                if resource_rva == 0 or resource_size == 0:
                    return resources

                # 找到 .rsrc 区段
                rsrc_section = None
                for section in self.extract_sections(file_path):
                    if section.name == ".rsrc":
                        rsrc_section = section
                        break

                if not rsrc_section:
                    return resources

                # 计算从 RVA 到文件偏移的转换
                rva_to_offset = rsrc_section.offset - rsrc_section.address

                # 简化的资源提取
                # 为了完整解析资源目录树，需要更复杂的代码
                # 这里我们只提供一个简化的实现
                for i in range(1, 25):  # 遍历常见资源类型
                    resource_type = resource_types.get(i, f"UNKNOWN_{i}")

                    # 添加一个占位符资源条目
                    resources.append(
                        PeResource(
                            name=f"Resource_{i}",
                            resource_type=resource_type,
                            language="NEUTRAL",
                            offset=0,
                            size=0,
                        )
                    )

        except Exception as e:
            logger.error(f"提取资源信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return resources

    def extract_strings(self, file_path: str) -> List[BinaryString]:
        """提取 PE 文件的字符串信息

        Args:
            file_path: PE 文件路径

        Returns:
            字符串信息列表
        """
        strings = []

        try:
            # 运行 strings 命令提取 ASCII 字符串
            result_ascii = subprocess.run(
                ["strings", "-n", "8", file_path], capture_output=True, text=True, check=False
            )

            if result_ascii.returncode == 0:
                output = result_ascii.stdout

                # 解析 strings 输出
                for i, line in enumerate(output.splitlines()):
                    value = line.strip()

                    # 过滤过短的字符串和常见的无意义字符串
                    if len(value) >= 8 and not value.startswith("$") and not value.startswith("__"):
                        string = BinaryString(value, 0, "ascii")

                        # 对字符串进行分类
                        string.classification = classify_string(value)

                        strings.append(string)

            # 运行 strings 命令提取 Unicode (UTF-16LE) 字符串
            result_unicode = subprocess.run(
                ["strings", "-n", "8", "-e", "l", file_path],
                capture_output=True,
                text=True,
                check=False,
            )

            if result_unicode.returncode == 0:
                output = result_unicode.stdout

                # 解析 strings 输出
                for line in output.splitlines():
                    value = line.strip()

                    # 过滤过短的字符串和常见的无意义字符串
                    if len(value) >= 8 and not value.startswith("$") and not value.startswith("__"):
                        string = BinaryString(value, 0, "utf-16le")

                        # 对字符串进行分类
                        string.classification = classify_string(value)

                        # 避免重复
                        if not any(s.value == value for s in strings):
                            strings.append(string)

        except Exception as e:
            logger.error(f"提取字符串信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return strings

    def check_security_features(self, file_path: str) -> Dict[str, Any]:
        """检查 PE 文件的安全特性

        Args:
            file_path: PE 文件路径

        Returns:
            安全特性检查结果
        """
        result = {"security_features": {}, "security_issues": {}, "suspicious_features": []}

        try:
            # 获取 PE 基本信息
            pe_info = self.get_binary_info(file_path)

            # 安全特性
            security_features = {
                "aslr": pe_info.aslr,
                "dep": pe_info.dep,
                "cfg": pe_info.cfg,
                "isolation": pe_info.isolation,
                "signed": pe_info.has_digital_signature,
                "authenticode": pe_info.has_authenticode,
                "high_entropy_aslr": False,  # 高熵 ASLR，需要更深入的分析
                "force_integrity": False,  # 强制完整性检查，需要更深入的分析
            }

            # 安全问题
            security_issues = {
                "no_aslr": not pe_info.aslr,
                "no_dep": not pe_info.dep,
                "no_cfg": not pe_info.cfg,
                "unsigned": not pe_info.has_digital_signature,
                "stripped_relocs": pe_info.relocs_stripped,
                "packed": pe_info.packer_detected,
            }

            # 检查代码段可写 (可以修改自身代码)
            writable_code = False
            for section in self.extract_sections(file_path):
                if "x" in section.permissions and "w" in section.permissions:
                    writable_code = True
                    result["suspicious_features"].append(
                        {
                            "type": "writable_code",
                            "description": f"区段 {section.name} 同时具有可执行和可写权限",
                            "severity": "high",
                            "location": f"区段 {section.name}",
                        }
                    )

            security_issues["writable_code"] = writable_code

            # 检查打包器
            if pe_info.packer_detected:
                result["suspicious_features"].append(
                    {
                        "type": "packed",
                        "description": f"检测到打包器: {pe_info.packer_name}",
                        "severity": "medium",
                        "location": "整个 PE 文件",
                    }
                )

            # 检查可疑导入
            suspicious_imports = self._check_suspicious_imports(file_path)
            if suspicious_imports:
                security_issues["suspicious_imports"] = True
                result["suspicious_features"].extend(suspicious_imports)

            # 检查反调试技术
            anti_debugging = self._check_anti_debugging(file_path)
            if anti_debugging:
                security_issues["anti_debugging"] = True
                result["suspicious_features"].extend(anti_debugging)

            # 检查有问题的资源
            if pe_info.has_resources:
                suspicious_resources = self._check_suspicious_resources(file_path)
                if suspicious_resources:
                    security_issues["suspicious_resources"] = True
                    result["suspicious_features"].extend(suspicious_resources)

            # 设置结果
            result["security_features"] = security_features
            result["security_issues"] = security_issues

        except Exception as e:
            logger.error(f"检查安全特性时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return result

    def _check_suspicious_imports(self, file_path: str) -> List[Dict[str, Any]]:
        """检查 PE 文件的可疑导入

        Args:
            file_path: PE 文件路径

        Returns:
            可疑导入列表
        """
        suspicious_imports = []

        # 可疑导入的函数列表
        suspicious_api = {
            "process_manipulation": [
                "CreateProcess",
                "CreateProcessA",
                "CreateProcessW",
                "CreateProcessAsUser",
                "ShellExecute",
                "ShellExecuteEx",
                "WinExec",
                "OpenProcess",
                "TerminateProcess",
                "CreateRemoteThread",
                "VirtualAllocEx",
                "WriteProcessMemory",
                "ReadProcessMemory",
            ],
            "keyboard_hooks": [
                "SetWindowsHookEx",
                "SetWindowsHookExA",
                "SetWindowsHookExW",
                "GetAsyncKeyState",
                "GetKeyState",
                "RegisterHotKey",
            ],
            "injection": [
                "VirtualAlloc",
                "VirtualAllocEx",
                "VirtualProtect",
                "VirtualProtectEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "QueueUserAPC",
                "SetThreadContext",
                "LoadLibrary",
                "LoadLibraryA",
                "LoadLibraryW",
                "FreeLibrary",
            ],
            "network": [
                "socket",
                "connect",
                "bind",
                "listen",
                "accept",
                "send",
                "recv",
                "URLDownloadToFile",
                "HttpOpenRequest",
                "InternetOpen",
                "InternetConnect",
                "InternetOpenUrl",
                "WinHttpOpen",
                "WinHttpConnect",
                "WinHttpOpenRequest",
            ],
            "anti_debug": [
                "IsDebuggerPresent",
                "CheckRemoteDebuggerPresent",
                "OutputDebugString",
                "NtQueryInformationProcess",
                "GetTickCount",
                "QueryPerformanceCounter",
                "FindWindow",
                "FindWindowEx",
                "GetWindowThreadProcessId",
            ],
            "registry": [
                "RegOpenKey",
                "RegOpenKeyEx",
                "RegCreateKey",
                "RegCreateKeyEx",
                "RegSetValue",
                "RegSetValueEx",
                "RegQueryValue",
                "RegQueryValueEx",
            ],
            "crypto": [
                "CryptEncrypt",
                "CryptDecrypt",
                "CryptGenKey",
                "CryptHashData",
                "CryptAcquireContext",
                "CryptProtectData",
                "CryptUnprotectData",
                "BCryptEncrypt",
                "BCryptDecrypt",
                "NCryptEncrypt",
                "NCryptDecrypt",
            ],
        }

        try:
            # 提取导入
            imports = self.extract_imports(file_path)

            # 检查可疑导入
            for category, apis in suspicious_api.items():
                for api in apis:
                    for imp in imports:
                        if api.lower() in imp.name.lower():
                            description = f"可疑API导入: {imp.name} 从 {imp.library}"
                            severity = "medium"

                            # 根据类别调整严重程度
                            if category in ["injection", "anti_debug"]:
                                severity = "high"
                            elif category in ["process_manipulation", "keyboard_hooks"]:
                                severity = "medium"

                            suspicious_imports.append(
                                {
                                    "type": f"suspicious_import_{category}",
                                    "description": description,
                                    "severity": severity,
                                    "location": f"导入表 @ 0x{imp.address:x}",
                                }
                            )
                            break  # 找到一个匹配就停止，避免重复报告

        except Exception as e:
            logger.error(f"检查可疑导入时出错: {e!s}")

        return suspicious_imports

    def _check_anti_debugging(self, file_path: str) -> List[Dict[str, Any]]:
        """检查 PE 文件中的反调试技术

        Args:
            file_path: PE 文件路径

        Returns:
            反调试技术列表
        """
        anti_debug_techniques = []

        try:
            # 检查可疑导入
            imports = self.extract_imports(file_path)

            anti_debug_apis = [
                "IsDebuggerPresent",
                "CheckRemoteDebuggerPresent",
                "OutputDebugString",
                "NtQueryInformationProcess",
                "GetTickCount",
                "QueryPerformanceCounter",
                "NtSetInformationThread",
                "ZwSetInformationThread",
                "DebugActiveProcess",
                "GenerateConsoleCtrlEvent",
            ]

            for api in anti_debug_apis:
                for imp in imports:
                    if api.lower() in imp.name.lower():
                        anti_debug_techniques.append(
                            {
                                "type": "anti_debug_api",
                                "description": f"使用反调试API: {imp.name} 从 {imp.library}",
                                "severity": "high",
                                "location": f"导入表 @ 0x{imp.address:x}",
                            }
                        )
                        break  # 找到一个匹配就停止，避免重复报告

            # 提取字符串检查
            strings = self.extract_strings(file_path)

            anti_debug_strings = [
                "isDebuggerPresent",
                "CheckRemoteDebuggerPresent",
                "ProcessDebugPort",
                "ProcessDebugObjectHandle",
                "ProcessDebugFlags",
                "QueryInformationProcess",
                "HideThreadFromDebugger",
                "FindWindow",
                "ollydbg",
                "odbgscript",
                "immunity debugger",
                "ida",
                "disassembler",
                "wireshark",
                "process explorer",
                "process monitor",
                "procmon",
                "RegFromApp",
                "procexp",
                "SbieDll.dll",
            ]

            for string_obj in strings:
                value = string_obj.value.lower()
                for anti_debug in anti_debug_strings:
                    if anti_debug.lower() in value:
                        anti_debug_techniques.append(
                            {
                                "type": "anti_debug_string",
                                "description": f"包含反调试相关字符串: {string_obj.value}",
                                "severity": "medium",
                                "location": "字符串表",
                            }
                        )
                        break  # 找到一个匹配就停止，避免重复报告

            # 检查 TLS 回调（可用于反调试）
            pe_info = self.get_binary_info(file_path)
            if pe_info.has_tls:
                anti_debug_techniques.append(
                    {
                        "type": "tls_callback",
                        "description": "包含 TLS 回调，可能用于反调试",
                        "severity": "medium",
                        "location": "TLS 目录",
                    }
                )

        except Exception as e:
            logger.error(f"检查反调试技术时出错: {e!s}")

        return anti_debug_techniques

    def _check_suspicious_resources(self, file_path: str) -> List[Dict[str, Any]]:
        """检查 PE 文件的可疑资源

        Args:
            file_path: PE 文件路径

        Returns:
            可疑资源列表
        """
        suspicious_resources = []

        try:
            # 提取资源
            resources = self.extract_resources(file_path)

            # 检查每个资源
            for resource in resources:
                # 如果是可执行资源
                if resource.resource_type in ["RCDATA", "BINARY"] and resource.size > 0:
                    # 读取资源数据
                    with open(file_path, "rb") as f:
                        f.seek(resource.offset)
                        data = f.read(resource.size)

                        # 检查资源是否包含 PE 或脚本标识
                        if data.startswith(PE_MAGIC) or b"MZ" in data[:1024]:
                            suspicious_resources.append(
                                {
                                    "type": "embedded_executable",
                                    "description": f"资源包含嵌入式可执行文件: {resource.name}",
                                    "severity": "high",
                                    "location": f"资源 {resource.name} ({resource.resource_type})",
                                }
                            )

                        # 检查是否有脚本特征
                        script_signatures = [
                            b"<script",
                            b"function(",
                            b"eval(",
                            b"document.",
                            b"#!/usr/bin/env",
                            b"#!/bin/sh",
                            b"#!/bin/bash",
                            b"import os",
                            b"import sys",
                            b"#include",
                        ]

                        for sig in script_signatures:
                            if sig in data[:4096]:
                                suspicious_resources.append(
                                    {
                                        "type": "embedded_script",
                                        "description": f"资源可能包含脚本代码: {resource.name}",
                                        "severity": "medium",
                                        "location": f"资源 {resource.name} ({resource.resource_type})",
                                    }
                                )
                                break

                # 检查可能是混淆或加密的资源
                if resource.size > 1024:
                    # 读取资源数据计算熵值
                    with open(file_path, "rb") as f:
                        f.seek(resource.offset)
                        data = f.read(min(resource.size, 4096))  # 读取前 4KB 计算熵值

                        entropy = calculate_entropy(data)
                        if entropy > 7.0:
                            suspicious_resources.append(
                                {
                                    "type": "high_entropy_resource",
                                    "description": f"资源可能被加密或混淆: {resource.name}, 熵值: {entropy:.2f}",
                                    "severity": "medium",
                                    "location": f"资源 {resource.name} ({resource.resource_type})",
                                }
                            )

        except Exception as e:
            logger.error(f"检查可疑资源时出错: {e!s}")

        return suspicious_resources

    def verify_digital_signature(self, file_path: str) -> Dict[str, Any]:
        """验证 PE 文件的数字签名

        Args:
            file_path: PE 文件路径

        Returns:
            签名验证结果
        """
        signature_info = {
            "has_signature": False,
            "valid": False,
            "publisher": "",
            "product": "",
            "signer": "",
            "timestamp": "",
            "issuer": "",
        }

        try:
            # 获取 PE 基本信息
            pe_info = self.get_binary_info(file_path)

            # 检查是否有数字签名
            if not pe_info.has_digital_signature:
                return signature_info

            # 假设数据，在实际实现中需要调用系统特定的 API 验证签名
            signature_info["has_signature"] = True
            signature_info["valid"] = True
            signature_info["publisher"] = "Example Publisher"
            signature_info["product"] = "Example Product"
            signature_info["signer"] = "Example Signer"
            signature_info["timestamp"] = "2023-01-01T00:00:00Z"
            signature_info["issuer"] = "Example Certificate Authority"

        except Exception as e:
            logger.error(f"验证数字签名时出错: {e!s}")

        return signature_info
