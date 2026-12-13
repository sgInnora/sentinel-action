#!/usr/bin/env python3

"""
Mach-O格式分析器

此模块实现了对Mach-O二进制格式的分析功能，支持macOS和iOS应用程序分析。
Mach-O格式是Apple平台使用的可执行文件格式，用于macOS和iOS系统。

作者: Claude
日期: 2025-04-06
"""

import logging
import os
import re
import string
import struct
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple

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
from ..utils.entropy_calculator import calculate_file_section_entropy, is_probably_packed
from ..utils.string_classifier import classify_string, is_suspicious_string


# Swift分析器集成 (2026-01-31)
try:
    from ...formats.ios.core.swift_analyzer import SwiftAnalysisResult, SwiftAnalyzer

    HAS_SWIFT_ANALYZER = True
except ImportError:
    HAS_SWIFT_ANALYZER = False
    SwiftAnalyzer = None
    SwiftAnalysisResult = None

logger = logging.getLogger("binary_analysis.macho")

# Mach-O Magic Numbers
MH_MAGIC = 0xFEEDFACE  # 32-bit Big Endian
MH_CIGAM = 0xCEFAEDFE  # 32-bit Little Endian
MH_MAGIC_64 = 0xFEEDFACF  # 64-bit Big Endian
MH_CIGAM_64 = 0xCFFAEDFE  # 64-bit Little Endian
FAT_MAGIC = 0xCAFEBABE  # Universal Binary Big Endian
FAT_CIGAM = 0xBEBAFECA  # Universal Binary Little Endian

# Mach-O CPU Types
CPU_TYPE_X86 = 7
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_POWERPC = 18
CPU_TYPE_POWERPC64 = 0x01000012

# Mach-O File Types
MH_OBJECT = 1  # Object file
MH_EXECUTE = 2  # Executable
MH_DYLIB = 6  # Dynamic library
MH_BUNDLE = 8  # Bundle/plug-in
MH_DSYM = 10  # Debug info

# Mach-O Load Command Types
LC_SEGMENT = 0x1  # 32-bit segment
LC_SYMTAB = 0x2  # Symbol table
LC_DYSYMTAB = 0xB  # Dynamic symbol table
LC_LOAD_DYLIB = 0xC  # Load dylib command
LC_ID_DYLIB = 0xD  # Dylib identification
LC_SEGMENT_64 = 0x19  # 64-bit segment
LC_MAIN = 0x28  # Entry point
LC_ENCRYPTION_INFO = 0x21  # Encryption info (32-bit)
LC_ENCRYPTION_INFO_64 = 0x2C  # Encryption info (64-bit)
LC_CODE_SIGNATURE = 0x1D  # Code signature

# Mach-O Protection Flags
VM_PROT_READ = 0x1
VM_PROT_WRITE = 0x2
VM_PROT_EXECUTE = 0x4


class MachoInfo(BinaryInfo):
    """Mach-O特有的文件信息类"""

    def __init__(self, file_path: str) -> None:
        """初始化Mach-O文件信息"""
        super().__init__(file_path, BinaryType.MACHO)
        self.is_fat = False  # 是否是通用二进制(Fat Binary)
        self.architectures = []  # 支持的架构列表
        self.file_type = ""  # 文件类型(MH_EXECUTE, MH_DYLIB等)
        self.is_pie = False  # 是否开启PIE
        self.is_encrypted = False  # 是否加密
        self.min_os_version = ""  # 最低OS版本
        self.sdk_version = ""  # SDK版本
        self.has_code_signature = False  # 是否有代码签名
        self.dylib_id = ""  # 动态库标识(仅对dylib有效)
        self.uuid = ""  # 文件UUID


class MachoSection(BinarySection):
    """Mach-O段信息扩展类"""

    def __init__(self, name: str, address: int, size: int, offset: int, permissions: str) -> None:
        """初始化段信息"""
        super().__init__(name, address, size, offset, permissions)
        self.segment = ""  # 所属段名称
        self.section_type = ""  # 段类型
        self.flags = 0  # 段标志

    def to_dict(self) -> Dict[str, Any]:
        """扩展字典表示"""
        result = super().to_dict()
        result.update(
            {"segment": self.segment, "section_type": self.section_type, "flags": self.flags}
        )
        return result


class MachoAnalysisResult(BinaryAnalysisResult):
    """Mach-O分析结果类"""

    def __init__(self, binary_info: MachoInfo) -> None:
        """初始化Mach-O分析结果"""
        super().__init__(binary_info)
        # Mach-O特有的分析结果
        self.dylibs: List[Dict[str, Any]] = []  # 依赖的dylib库
        self.encryption_info: Optional[Dict[str, Any]] = None  # 加密信息
        self.code_signature: Optional[Dict[str, Any]] = None  # 代码签名信息
        self.entitlements: Optional[Dict[str, Any]] = None  # 权限信息
        self.objc_info: Optional[Dict[str, Any]] = None  # Objective-C信息
        self.swift_info: Optional[Dict[str, Any]] = None  # Swift信息

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        result = super().to_dict()
        result.update(
            {
                "dylibs": self.dylibs,
                "encryption_info": self.encryption_info,
                "code_signature": self.code_signature,
                "entitlements": self.entitlements,
                "objc_info": self.objc_info,
                "swift_info": self.swift_info,
            }
        )
        return result


class MachoAnalyzer(BinaryFormatAnalyzer):
    """Mach-O格式分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.otool_path = self._find_otool()
        self.nm_path = self._find_nm()
        self.strings_path = self._find_strings()
        self.codesign_path = self._find_codesign()

    def _find_otool(self) -> str:
        """查找otool路径"""
        return self._find_tool("otool", ["otool", "/usr/bin/otool"])

    def _find_nm(self) -> str:
        """查找nm路径"""
        return self._find_tool("nm", ["nm", "/usr/bin/nm"])

    def _find_strings(self) -> str:
        """查找strings路径"""
        return self._find_tool("strings", ["strings", "/usr/bin/strings"])

    def _find_codesign(self) -> str:
        """查找codesign路径"""
        return self._find_tool("codesign", ["codesign", "/usr/bin/codesign"])

    def _find_tool(self, tool_name: str, paths: List[str]) -> str:
        """查找工具路径"""
        # 首先尝试直接查找命令
        try:
            result = subprocess.run(
                ["which", tool_name], check=True, capture_output=True, text=True
            )
            path = result.stdout.strip()
            if path and os.path.exists(path):
                return path
        except (subprocess.SubprocessError, FileNotFoundError):
            pass

        # 然后尝试预定义路径
        for path in paths:
            if os.path.exists(path):
                return path

        # 最后返回命令名，依赖系统PATH
        logger.warning(f"找不到{tool_name}的绝对路径，将使用命令名")
        return tool_name

    def can_analyze(self, file_path: str) -> bool:
        """检查是否是Mach-O文件

        Args:
            file_path: 文件路径

        Returns:
            如果是Mach-O文件则返回True，否则返回False
        """
        if not os.path.exists(file_path) or os.path.isdir(file_path):
            return False

        try:
            with open(file_path, "rb") as f:
                magic = struct.unpack("<I", f.read(4))[0]
                return magic in [MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64, FAT_MAGIC, FAT_CIGAM]
        except (OSError, struct.error):
            return False

    def get_binary_info(self, file_path: str) -> MachoInfo:
        """获取Mach-O文件的基本信息

        Args:
            file_path: 文件路径

        Returns:
            Mach-O文件信息
        """
        info = MachoInfo(file_path)

        try:
            # 使用otool工具获取文件头信息
            result = subprocess.run(
                [self.otool_path, "-h", file_path], check=True, capture_output=True, text=True
            )
            output = result.stdout

            # 检查是否是FAT二进制文件
            if "fat_header" in output or "fat_arch" in output:
                info.is_fat = True

                # 获取架构列表
                arch_result = subprocess.run(
                    [self.otool_path, "-f", file_path], check=True, capture_output=True, text=True
                )
                arch_output = arch_result.stdout

                # 解析架构信息
                arch_pattern = r"architecture\s+(\w+)"
                architectures = re.findall(arch_pattern, arch_output)
                info.architectures = architectures

                # 获取主架构信息
                if architectures:
                    # 如果有ARM64架构，优先使用它
                    if "arm64" in architectures:
                        info.arch = BinaryArch.ARM64
                        info.bit_width = 64
                    # 如果有x86_64架构，次优先使用它
                    elif "x86_64" in architectures:
                        info.arch = BinaryArch.X86_64
                        info.bit_width = 64
                    # 否则使用第一个架构
                    else:
                        arch_str = architectures[0].lower()
                        if "arm64" in arch_str:
                            info.arch = BinaryArch.ARM64
                            info.bit_width = 64
                        elif "arm" in arch_str:
                            info.arch = BinaryArch.ARM
                            info.bit_width = 32
                        elif "x86_64" in arch_str:
                            info.arch = BinaryArch.X86_64
                            info.bit_width = 64
                        elif "i386" in arch_str or "x86" in arch_str:
                            info.arch = BinaryArch.X86
                            info.bit_width = 32
                        elif "ppc64" in arch_str:
                            info.arch = BinaryArch.PPC64
                            info.bit_width = 64
                        elif "ppc" in arch_str:
                            info.arch = BinaryArch.PPC
                            info.bit_width = 32
            else:
                # 非FAT文件，直接解析文件头
                header_pattern = (
                    r"magic\s+(\w+).*?cputype\s+(\d+).*?cpusubtype\s+(\d+).*?filetype\s+(\d+)"
                )
                match = re.search(header_pattern, output, re.DOTALL)
                if match:
                    magic_hex, cpu_type, cpu_subtype, file_type = match.groups()

                    # 解析CPU类型
                    cpu_type = int(cpu_type)
                    if cpu_type == CPU_TYPE_X86:
                        info.arch = BinaryArch.X86
                        info.bit_width = 32
                    elif cpu_type == CPU_TYPE_X86_64:
                        info.arch = BinaryArch.X86_64
                        info.bit_width = 64
                    elif cpu_type == CPU_TYPE_ARM:
                        info.arch = BinaryArch.ARM
                        info.bit_width = 32
                    elif cpu_type == CPU_TYPE_ARM64:
                        info.arch = BinaryArch.ARM64
                        info.bit_width = 64
                    elif cpu_type == CPU_TYPE_POWERPC:
                        info.arch = BinaryArch.PPC
                        info.bit_width = 32
                    elif cpu_type == CPU_TYPE_POWERPC64:
                        info.arch = BinaryArch.PPC64
                        info.bit_width = 64

                    # 解析文件类型
                    file_type = int(file_type)
                    if file_type == MH_EXECUTE:
                        info.file_type = "MH_EXECUTE"
                    elif file_type == MH_DYLIB:
                        info.file_type = "MH_DYLIB"
                    elif file_type == MH_BUNDLE:
                        info.file_type = "MH_BUNDLE"
                    elif file_type == MH_OBJECT:
                        info.file_type = "MH_OBJECT"
                    elif file_type == MH_DSYM:
                        info.file_type = "MH_DSYM"
                    else:
                        info.file_type = f"UNKNOWN({file_type})"

                    # 解析魔数判断字节序
                    magic_value = int(magic_hex, 16)
                    if magic_value in [MH_MAGIC, MH_MAGIC_64]:
                        info.endian = "big"
                    elif magic_value in [MH_CIGAM, MH_CIGAM_64]:
                        info.endian = "little"

            # 获取入口点
            entry_result = subprocess.run(
                [self.otool_path, "-l", file_path], check=True, capture_output=True, text=True
            )
            entry_output = entry_result.stdout

            # 查找LC_MAIN命令中的入口点
            main_pattern = r"cmd\s+LC_MAIN.*?entryoff\s+(\w+)"
            main_match = re.search(main_pattern, entry_output, re.DOTALL)
            if main_match:
                info.entry_point = int(main_match.group(1), 16)
            else:
                # 旧版Mach-O可能使用LC_UNIXTHREAD
                unixthread_pattern = r"cmd\s+LC_UNIXTHREAD"
                if re.search(unixthread_pattern, entry_output):
                    # 这种情况入口点可能是__TEXT段的起始地址
                    text_pattern = r"segname\s+__TEXT.*?vmaddr\s+(\w+)"
                    text_match = re.search(text_pattern, entry_output, re.DOTALL)
                    if text_match:
                        info.entry_point = int(text_match.group(1), 16)

            # 检查是否开启PIE
            flags_pattern = r"flags\s+(\w+)"
            flags_match = re.search(flags_pattern, output)
            if flags_match:
                flags = int(flags_match.group(1), 16)
                info.is_pie = (flags & 0x200000) != 0  # MH_PIE flag

            # 检查是否加密
            if "LC_ENCRYPTION_INFO" in entry_output or "LC_ENCRYPTION_INFO_64" in entry_output:
                crypt_pattern = r"cryptid\s+(\d+)"
                crypt_match = re.search(crypt_pattern, entry_output)
                if crypt_match and int(crypt_match.group(1)) > 0:
                    info.is_encrypted = True

            # 检查代码签名
            if "LC_CODE_SIGNATURE" in entry_output:
                info.has_code_signature = True

            # 获取版本信息
            version_pattern = r"LC_VERSION_MIN_(\w+).*?version\s+(\d+\.\d+)"
            version_match = re.search(version_pattern, entry_output, re.DOTALL)
            if version_match:
                platform, version = version_match.groups()
                info.min_os_version = f"{platform.lower()} {version}"

            # 获取SDK版本
            sdk_pattern = r"LC_SDK_VERSION.*?version\s+(\d+\.\d+)"
            sdk_match = re.search(sdk_pattern, entry_output, re.DOTALL)
            if sdk_match:
                info.sdk_version = sdk_match.group(1)

            # 获取dylib_id (仅对动态库有效)
            if info.file_type == "MH_DYLIB":
                dylib_pattern = r"LC_ID_DYLIB.*?name\s+(.*?)\s+\("
                dylib_match = re.search(dylib_pattern, entry_output, re.DOTALL)
                if dylib_match:
                    info.dylib_id = dylib_match.group(1).strip()

            # 获取UUID
            uuid_pattern = r"LC_UUID.*?uuid\s+(\S+)"
            uuid_match = re.search(uuid_pattern, entry_output, re.DOTALL)
            if uuid_match:
                info.uuid = uuid_match.group(1)

        except subprocess.SubprocessError as e:
            logger.error(f"执行otool时出错: {e}")

        return info

    def analyze(
        self, file_path: str, analysis_options: Dict[str, Any] = None
    ) -> MachoAnalysisResult:
        """分析Mach-O文件

        Args:
            file_path: 文件路径
            analysis_options: 分析选项

        Returns:
            Mach-O分析结果
        """
        # 获取基本信息
        info = self.get_binary_info(file_path)
        result = MachoAnalysisResult(info)

        # 设置默认分析选项
        options = {
            "sections": True,
            "symbols": True,
            "imports": True,
            "exports": True,
            "strings": True,
            "security_features": True,
            "suspicious_features": True,
            "code_signature": True,
            "entitlements": True,
            "objc_info": True,
            "swift_info": True,  # Swift分析 (2026-01-31新增)
        }

        # 应用用户指定的分析选项
        if analysis_options:
            options.update(analysis_options)

        try:
            # 提取段信息
            if options.get("sections", True):
                result.sections = self.extract_sections(file_path)

                # 计算段熵值
                for section in result.sections:
                    try:
                        if section.size > 0:
                            section.entropy = calculate_file_section_entropy(
                                file_path, section.offset, section.size
                            )
                    except Exception as e:
                        logger.warning(f"计算段 {section.name} 熵值时出错: {e}")

            # 提取符号
            if options.get("symbols", True):
                result.symbols = self.extract_symbols(file_path)

            # 提取导入
            if options.get("imports", True):
                result.imports = self.extract_imports(file_path)
                # 还需要提取依赖的dylib库
                result.dylibs = self._extract_dylibs(file_path)

            # 提取导出
            if options.get("exports", True):
                result.exports = self.extract_exports(file_path)

            # 提取字符串
            if options.get("strings", True):
                result.strings = self.extract_strings(file_path)

                # 对字符串进行分类
                for string in result.strings:
                    try:
                        string.classification = classify_string(string.value)
                    except Exception as e:
                        logger.warning(f"分类字符串 '{string.value[:20]}...' 时出错: {e}")

            # 检查安全特性
            if options.get("security_features", True):
                result.format_specific_info["security_features"] = self.check_security_features(
                    file_path
                )

            # 检查可疑特性
            if options.get("suspicious_features", True):
                result.suspicious_features = self._check_suspicious_features(file_path, result)

            # 获取代码签名信息
            if options.get("code_signature", True) and info.has_code_signature:
                result.code_signature = self._check_code_signature(file_path)

            # 获取权限信息(entitlements)
            if options.get("entitlements", True):
                result.entitlements = self._extract_entitlements(file_path)

            # 获取Objective-C信息
            if options.get("objc_info", True):
                result.objc_info = self._extract_objc_info(file_path)

            # 获取Swift信息 (2026-01-31新增)
            if options.get("swift_info", True):
                result.swift_info = self._extract_swift_info(
                    file_path, sections=result.sections, symbols=result.symbols
                )

            # 获取加密信息
            if info.is_encrypted:
                result.encryption_info = self._extract_encryption_info(file_path)

        except Exception as e:
            logger.error(f"分析 {file_path} 时出错: {e}")
            import traceback

            logger.debug(traceback.format_exc())

        return result

    def extract_sections(self, file_path: str) -> List[MachoSection]:
        """提取Mach-O文件的段信息

        Args:
            file_path: 文件路径

        Returns:
            段信息列表
        """
        sections = []

        try:
            # 使用otool获取段信息
            result = subprocess.run(
                [self.otool_path, "-l", file_path], check=True, capture_output=True, text=True
            )
            output = result.stdout

            # 查找所有段(segment)
            segment_pattern = r"segname\s+(\S+).*?vmaddr\s+(\w+).*?vmsize\s+(\w+).*?fileoff\s+(\w+).*?filesize\s+(\w+).*?maxprot\s+(\w+).*?initprot\s+(\w+)"
            segment_matches = re.finditer(segment_pattern, output, re.DOTALL)

            for segment_match in segment_matches:
                seg_name, addr, size, offset, file_size, maxprot, initprot = segment_match.groups()

                # 转换为整数
                addr = int(addr, 16)
                size = int(size, 16)
                offset = int(offset, 16)
                file_size = int(file_size, 16)
                maxprot = int(maxprot, 16)
                initprot = int(initprot, 16)

                # 获取权限字符串
                permissions = ""
                if initprot & VM_PROT_READ:
                    permissions += "r"
                else:
                    permissions += "-"

                if initprot & VM_PROT_WRITE:
                    permissions += "w"
                else:
                    permissions += "-"

                if initprot & VM_PROT_EXECUTE:
                    permissions += "x"
                else:
                    permissions += "-"

                # 创建段对象
                segment = MachoSection(seg_name, addr, size, offset, permissions)
                segment.segment = seg_name
                sections.append(segment)

                # 查找该段内的所有节(section)
                section_text = output[segment_match.end() : output.find("LC_", segment_match.end())]
                section_pattern = r"sectname\s+(\S+).*?segname\s+(\S+).*?addr\s+(\w+).*?size\s+(\w+).*?offset\s+(\w+).*?flags\s+(\w+)"
                section_matches = re.finditer(section_pattern, section_text, re.DOTALL)

                for section_match in section_matches:
                    sect_name, seg_name_check, sect_addr, sect_size, sect_offset, flags = (
                        section_match.groups()
                    )

                    # 确保节属于当前段
                    if seg_name_check != seg_name:
                        continue

                    # 转换为整数
                    sect_addr = int(sect_addr, 16)
                    sect_size = int(sect_size, 16)
                    sect_offset = int(sect_offset, 16)
                    flags = int(flags, 16)

                    # 创建节对象(使用段的权限)
                    section = MachoSection(
                        sect_name, sect_addr, sect_size, sect_offset, permissions
                    )
                    section.segment = seg_name
                    section.flags = flags

                    # 解析节类型
                    section_type = flags & 0xFF  # 低8位是类型
                    section_attrs = flags & 0xFFFFFF00  # 高24位是属性

                    # 常见节类型
                    section_types = {
                        0: "S_REGULAR",
                        1: "S_ZEROFILL",
                        2: "S_CSTRING_LITERALS",
                        3: "S_4BYTE_LITERALS",
                        4: "S_8BYTE_LITERALS",
                        5: "S_LITERAL_POINTERS",
                        6: "S_NON_LAZY_SYMBOL_POINTERS",
                        7: "S_LAZY_SYMBOL_POINTERS",
                        8: "S_SYMBOL_STUBS",
                        9: "S_MOD_INIT_FUNC_POINTERS",
                        10: "S_MOD_TERM_FUNC_POINTERS",
                        11: "S_COALESCED",
                        12: "S_GB_ZEROFILL",
                        13: "S_INTERPOSING",
                        14: "S_16BYTE_LITERALS",
                        15: "S_DTRACE_DOF",
                        16: "S_LAZY_DYLIB_SYMBOL_POINTERS",
                    }

                    section.section_type = section_types.get(
                        section_type, f"UNKNOWN({section_type})"
                    )

                    sections.append(section)

        except subprocess.SubprocessError as e:
            logger.error(f"执行otool提取段信息时出错: {e}")

        return sections

    def extract_symbols(self, file_path: str) -> List[BinarySymbol]:
        """提取Mach-O文件的符号信息

        Args:
            file_path: 文件路径

        Returns:
            符号信息列表
        """
        symbols = []

        try:
            # 使用nm获取符号信息
            result = subprocess.run(
                [self.nm_path, "-n", file_path], check=True, capture_output=True, text=True
            )
            output = result.stdout

            # 解析nm输出
            # 格式: 地址 类型 符号名
            symbol_pattern = r"([0-9a-f]+)\s+([A-Za-z\?])\s+(.+)"
            symbol_matches = re.finditer(symbol_pattern, output)

            for match in symbol_matches:
                addr_str, type_char, name = match.groups()

                # 转换地址为整数
                addr = int(addr_str, 16)

                # 解析符号类型
                symbol_type = "UNKNOWN"
                binding = "UNKNOWN"
                section = "UNKNOWN"

                if type_char == "T":
                    symbol_type = "FUNC"
                    binding = "GLOBAL"
                    section = "__TEXT"
                elif type_char == "t":
                    symbol_type = "FUNC"
                    binding = "LOCAL"
                    section = "__TEXT"
                elif type_char == "D":
                    symbol_type = "OBJECT"
                    binding = "GLOBAL"
                    section = "__DATA"
                elif type_char == "d":
                    symbol_type = "OBJECT"
                    binding = "LOCAL"
                    section = "__DATA"
                elif type_char == "B":
                    symbol_type = "OBJECT"
                    binding = "GLOBAL"
                    section = "__BSS"
                elif type_char == "b":
                    symbol_type = "OBJECT"
                    binding = "LOCAL"
                    section = "__BSS"
                elif type_char == "U":
                    symbol_type = "UNDEF"
                    binding = "GLOBAL"

                # 创建符号对象
                symbol = BinarySymbol(name, addr, 0, symbol_type, binding, section)
                symbols.append(symbol)

            # 尝试提取符号大小(比较复杂，需要按段排序符号并计算差异)
            symbols.sort(key=lambda s: (s.section, s.address))
            for i in range(len(symbols) - 1):
                current = symbols[i]
                next_sym = symbols[i + 1]

                # 只对同一段内的相邻符号计算大小
                if current.section == next_sym.section and current.section != "UNKNOWN":
                    size = next_sym.address - current.address
                    if size > 0 and size < 10 * 1024 * 1024:  # 限制大小为10MB以防异常
                        current.size = size

        except subprocess.SubprocessError as e:
            logger.warning(f"执行nm提取符号信息时出错: {e}")

            # 尝试使用otool-l作为备用方法
            try:
                symbols_result = subprocess.run(
                    [self.otool_path, "-l", file_path], check=True, capture_output=True, text=True
                )
                symbols_output = symbols_result.stdout

                # 查找符号表信息
                symtab_pattern = r"cmd\s+LC_SYMTAB.*?symoff\s+(\w+).*?nsyms\s+(\w+).*?stroff\s+(\w+).*?strsize\s+(\w+)"
                symtab_match = re.search(symtab_pattern, symbols_output, re.DOTALL)

                if symtab_match:
                    # 对于这种情况，只能获取有限的信息，至少提供一些符号计数
                    nsyms = int(symtab_match.group(2), 16)
                    logger.info(f"使用备用方法识别到 {nsyms} 个符号")

                    # 添加一个占位符符号
                    symbol = BinarySymbol("<symtab_available>", 0, 0, "INFO", "UNKNOWN", "UNKNOWN")
                    symbols.append(symbol)
            except subprocess.SubprocessError as e2:
                logger.error(f"备用符号提取方法也失败: {e2}")

        return symbols

    def extract_imports(self, file_path: str) -> List[BinaryImport]:
        """提取Mach-O文件的导入信息

        Args:
            file_path: 文件路径

        Returns:
            导入信息列表
        """
        imports = []

        try:
            # 使用otool -L获取导入库和符号信息
            result = subprocess.run(
                [self.otool_path, "-L", file_path], check=True, capture_output=True, text=True
            )
            output = result.stdout

            # 解析导入库
            # 格式: library_name (compatibility_version, current_version)
            library_pattern = r"\t(.*?)\s+\(compatibility version .*?\)"
            libraries = re.findall(library_pattern, output)

            # 使用otool -l来获取绑定信息而不是-bind参数（-bind参数在某些版本的otool中不支持）
            bind_result = subprocess.run(
                [self.otool_path, "-l", file_path], check=True, capture_output=True, text=True
            )
            bind_output = bind_result.stdout

            # 查找BIND信息段
            bind_section = ""
            if "BIND_INFO" in bind_output:
                bind_section_pattern = r"(cmd\s+LC_DYLD_INFO.*?BIND_INFO.*?)(?:cmd\s+|$)"
                bind_section_match = re.search(bind_section_pattern, bind_output, re.DOTALL)
                if bind_section_match:
                    bind_section = bind_section_match.group(1)

            # 尝试直接从共享库名称中提取基本信息
            lib_names = []
            lib_pattern = r"name\s+([^\(]+)\s+\("
            lib_matches = re.finditer(lib_pattern, bind_output, re.DOTALL)
            for match in lib_matches:
                lib_name = match.group(1).strip()
                if lib_name not in lib_names:
                    lib_names.append(lib_name)

            # 从共享库信息中创建基本导入对象
            for lib_name in lib_names:
                # 清理库名称
                clean_lib_name = lib_name.split("/")[-1]
                if ".dylib" not in clean_lib_name:
                    clean_lib_name += ".dylib"

                # 为每个库创建一个通用导入项
                imp = BinaryImport("<library_symbols>", clean_lib_name, 0)
                imports.append(imp)

            # 有些Mach-O文件不支持-bind选项，尝试使用其他方法
            if not imports:
                # 尝试使用__la_symbol_ptr和__nl_symbol_ptr节
                lazy_result = subprocess.run(
                    [self.otool_path, "-lv", file_path], check=True, capture_output=True, text=True
                )
                lazy_output = lazy_result.stdout

                # 查找懒加载和非懒加载符号指针
                section_pattern = r"Section\n.*?sectname\s+((__la_symbol_ptr|__nl_symbol_ptr)).*?addr\s+(\w+).*?size\s+(\w+).*?offset\s+(\w+)"
                section_matches = re.finditer(section_pattern, lazy_output, re.DOTALL)

                for section_match in section_matches:
                    section_name, addr, size, offset = section_match.groups()

                    # 此时我们知道这些是导入符号，但没有详细信息
                    # 可以从dyld_info获取更多信息，但这超出了基本分析的范围

                    # 如果没有找到导入，至少添加一个占位符
                    if not imports:
                        imp = BinaryImport("<imports_available>", "system", 0)
                        imports.append(imp)

        except subprocess.SubprocessError as e:
            logger.error(f"执行otool提取导入信息时出错: {e}")

        return imports

    def _extract_dylibs(self, file_path: str) -> List[Dict[str, Any]]:
        """提取Mach-O文件依赖的动态库

        Args:
            file_path: 文件路径

        Returns:
            动态库信息列表
        """
        dylibs = []

        try:
            # 使用otool -L获取依赖库信息
            result = subprocess.run(
                [self.otool_path, "-L", file_path], check=True, capture_output=True, text=True
            )
            output = result.stdout

            # 解析依赖库
            # 格式: library_name (compatibility_version x.y.z, current_version a.b.c)
            library_pattern = (
                r"\t(.*?)\s+\(compatibility version ([\d\.]+), current version ([\d\.]+)\)"
            )
            library_matches = re.finditer(library_pattern, output)

            for match in library_matches:
                path, compat_version, current_version = match.groups()

                # 跳过自身的路径
                if path.endswith(os.path.basename(file_path)):
                    continue

                # 提取库名称
                name = os.path.basename(path)

                dylib = {
                    "name": name,
                    "path": path,
                    "compatibility_version": compat_version,
                    "current_version": current_version,
                }
                dylibs.append(dylib)

        except subprocess.SubprocessError as e:
            logger.error(f"执行otool提取依赖库信息时出错: {e}")

        return dylibs

    def extract_exports(self, file_path: str) -> List[BinaryExport]:
        """提取Mach-O文件的导出信息

        Args:
            file_path: 文件路径

        Returns:
            导出信息列表
        """
        exports = []

        try:
            # 使用nm -g获取全局符号
            result = subprocess.run(
                [self.nm_path, "-g", file_path], check=True, capture_output=True, text=True
            )
            output = result.stdout

            # 解析nm输出
            # 格式: 地址 类型 符号名
            symbol_pattern = r"([0-9a-f]+)\s+([A-Z])\s+(.+)"
            symbol_matches = re.finditer(symbol_pattern, output)

            for match in symbol_matches:
                addr_str, type_char, name = match.groups()

                # 只考虑导出的全局定义
                if type_char in ["T", "D", "B", "C"]:
                    # 转换地址为整数
                    addr = int(addr_str, 16)

                    # 创建导出对象 (Mach-O没有序号概念)
                    exp = BinaryExport(name, addr)
                    exports.append(exp)

        except subprocess.SubprocessError as e:
            logger.warning(f"执行nm提取导出信息时出错: {e}")

            # 尝试使用otool作为备用方法
            try:
                # 导出信息可能在dyld_info中
                exports_result = subprocess.run(
                    [self.otool_path, "-l", file_path], check=True, capture_output=True, text=True
                )
                exports_output = exports_result.stdout

                # 查找导出信息
                export_pattern = r"cmd\s+LC_DYLD_INFO.*?export_off\s+(\w+).*?export_size\s+(\w+)"
                export_match = re.search(export_pattern, exports_output, re.DOTALL)

                if export_match and int(export_match.group(2), 16) > 0:
                    # 对于这种情况，只能获取有限的信息，至少提供一个占位符
                    logger.info("检测到导出信息，但无法详细解析")

                    # 添加一个占位符导出
                    exp = BinaryExport("<exports_available>", 0)
                    exports.append(exp)
            except subprocess.SubprocessError as e2:
                logger.error(f"备用导出提取方法也失败: {e2}")

        return exports

    def extract_strings(self, file_path: str) -> List[BinaryString]:
        """提取Mach-O文件的字符串

        Args:
            file_path: 文件路径

        Returns:
            字符串列表
        """
        strings = []

        try:
            # 使用strings工具提取ASCII字符串
            try:
                result = subprocess.run(
                    [self.strings_path, "-a", file_path], check=True, capture_output=True, text=True
                )
                output = result.stdout
            except subprocess.SubprocessError as e:
                # 如果strings命令失败，尝试直接读取文件并提取可打印字符
                logger.warning(f"strings命令失败 ({e})，尝试直接提取ASCII字符串")
                with open(file_path, "rb") as f:
                    binary_data = f.read()

                # 找出所有至少4个连续的可打印ASCII字符
                printable_chars = set(string.printable.encode("ascii"))
                output = ""
                current_string = bytearray()

                for byte in binary_data:
                    if byte in printable_chars:
                        current_string.append(byte)
                    elif len(current_string) >= 4:
                        # 找到了一个字符串
                        output += current_string.decode("ascii") + "\n"
                        current_string = bytearray()
                    else:
                        # 重置当前字符串
                        current_string = bytearray()

            # 过滤并处理字符串
            for line in output.splitlines():
                line = line.strip()

                # 过滤掉太短的字符串和常见的无意义字符串
                if len(line) >= 4 and not line.startswith("_"):
                    # 对于strings命令，我们无法直接获取字符串地址
                    # 可以添加-t x选项以包含偏移量，但格式需要额外解析
                    string = BinaryString(line, 0, "ascii")
                    strings.append(string)

            # 尝试提取UTF-16字符串，不同版本的strings命令可能有不同参数
            try:
                # 尝试使用-e l参数（一些较新版本的strings使用此参数表示little-endian UTF-16）
                utf16_result = subprocess.run(
                    [self.strings_path, "-a", "-e", "l", file_path],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                utf16_output = utf16_result.stdout
            except subprocess.SubprocessError:
                # 如果失败，尝试使用-16参数（一些旧版本的strings使用此参数）
                try:
                    utf16_result = subprocess.run(
                        [self.strings_path, "-a", "-16", file_path],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    utf16_output = utf16_result.stdout
                except subprocess.SubprocessError:
                    # 如果都失败，则跳过UTF-16字符串
                    logger.warning("无法提取UTF-16字符串，跳过")
                    utf16_output = ""

            for line in utf16_output.splitlines():
                line = line.strip()

                # 过滤掉已提取的ASCII字符串和太短的字符串
                if len(line) >= 4 and not any(s.value == line for s in strings):
                    string = BinaryString(line, 0, "utf-16")
                    strings.append(string)

        except subprocess.SubprocessError as e:
            logger.error(f"执行strings提取字符串时出错: {e}")

        return strings

    def check_security_features(self, file_path: str) -> Dict[str, Any]:
        """检查Mach-O文件的安全特性

        Args:
            file_path: 文件路径

        Returns:
            安全特性检查结果
        """
        security_features = {
            "pie": False,  # 位置无关可执行文件
            "stack_canary": False,  # 栈保护
            "restrict": False,  # 限制段权限
            "code_signature": False,  # 代码签名
            "arc": False,  # 自动引用计数
            "encrypted": False,  # 加密
            "entitlements": {},  # 权限
        }

        try:
            # 获取文件头信息
            result = subprocess.run(
                [self.otool_path, "-hv", file_path], check=True, capture_output=True, text=True
            )
            output = result.stdout

            # 检查PIE标志
            if "PIE" in output:
                security_features["pie"] = True

            # 获取加载命令
            lcmd_result = subprocess.run(
                [self.otool_path, "-l", file_path], check=True, capture_output=True, text=True
            )
            lcmd_output = lcmd_result.stdout

            # 检查代码签名
            if "LC_CODE_SIGNATURE" in lcmd_output:
                security_features["code_signature"] = True

            # 检查加密
            if "LC_ENCRYPTION_INFO" in lcmd_output or "LC_ENCRYPTION_INFO_64" in lcmd_output:
                crypt_pattern = r"cryptid\s+(\d+)"
                crypt_match = re.search(crypt_pattern, lcmd_output)
                if crypt_match and int(crypt_match.group(1)) > 0:
                    security_features["encrypted"] = True

            # 检查段权限限制
            if "__RESTRICT" in lcmd_output or "__restrict" in lcmd_output:
                security_features["restrict"] = True

            # 检查栈保护
            # 使用nm查找栈保护相关符号
            nm_result = subprocess.run(
                [self.nm_path, file_path], check=True, capture_output=True, text=True
            )
            nm_output = nm_result.stdout

            if "___stack_chk_fail" in nm_output or "___stack_chk_guard" in nm_output:
                security_features["stack_canary"] = True

            # 检查ARC
            if "_objc_release" in nm_output and "_objc_retain" in nm_output:
                security_features["arc"] = True

            # 获取权限信息
            security_features["entitlements"] = self._extract_entitlements(file_path)

        except subprocess.SubprocessError as e:
            logger.error(f"检查安全特性时出错: {e}")

        return security_features

    def _check_suspicious_features(
        self, file_path: str, result: MachoAnalysisResult
    ) -> List[Dict[str, Any]]:
        """检查Mach-O文件的可疑特性

        Args:
            file_path: 文件路径
            result: 已有的分析结果

        Returns:
            可疑特性列表
        """
        suspicious_features = []

        # 检查高熵段(可能是加密或混淆)
        high_entropy_sections = []
        for section in result.sections:
            if section.entropy > 7.0:
                high_entropy_sections.append(section.name)

        if high_entropy_sections:
            suspicious_features.append(
                {
                    "type": "HIGH_ENTROPY",
                    "description": f"发现高熵段，可能存在加密或混淆: {', '.join(high_entropy_sections)}",
                    "severity": "medium",
                    "sections": high_entropy_sections,
                }
            )

        # 检查可疑的导入函数
        suspicious_imports = self._check_suspicious_imports(file_path, result.imports)
        if suspicious_imports:
            for imp in suspicious_imports:
                suspicious_features.append(imp)

        # 检查可疑的字符串
        suspicious_strings = []
        for string in result.strings:
            if (
                hasattr(string, "classification")
                and string.classification
                and is_suspicious_string(string.classification)
            ):
                suspicious_strings.append(
                    {"value": string.value, "classification": string.classification}
                )

        if suspicious_strings:
            num_shown = min(5, len(suspicious_strings))
            examples = [s["value"][:30] for s in suspicious_strings[:num_shown]]

            suspicious_features.append(
                {
                    "type": "SUSPICIOUS_STRINGS",
                    "description": f"发现{len(suspicious_strings)}个可疑字符串，例如: {', '.join(examples)}",
                    "severity": "medium",
                    "count": len(suspicious_strings),
                    "examples": examples,
                }
            )

        # 检查反调试技术
        anti_debug = self._check_anti_debugging(file_path)
        if anti_debug:
            for feature in anti_debug:
                suspicious_features.append(feature)

        # 检查可疑权限
        if result.entitlements:
            suspicious_entitlements = self._check_suspicious_entitlements(result.entitlements)
            if suspicious_entitlements:
                for entitlement in suspicious_entitlements:
                    suspicious_features.append(entitlement)

        # 检查可执行栈或堆
        for section in result.sections:
            if "w" in section.permissions and "x" in section.permissions:
                suspicious_features.append(
                    {
                        "type": "WRITABLE_AND_EXECUTABLE",
                        "description": f"段 {section.name} 同时具有写入和执行权限",
                        "severity": "high",
                        "section": section.name,
                    }
                )

        return suspicious_features

    def _check_suspicious_imports(
        self, file_path: str, imports: List[BinaryImport]
    ) -> List[Dict[str, Any]]:
        """检查可疑的导入函数

        Args:
            file_path: 文件路径
            imports: 导入函数列表

        Returns:
            可疑导入特性列表
        """
        suspicious_features = []

        # 定义可疑函数字典，格式: {库名: {函数名: 描述}}
        suspicious_functions = {
            "libsystem_kernel.dylib": {
                "ptrace": "进程调试相关函数，可能用于反调试或代码注入",
                "task_for_pid": "进程操作相关函数，可能用于进程注入或权限提升",
                "mach_vm_protect": "内存保护修改，可能用于代码注入",
            },
            "libdyld.dylib": {"_dyld_get_image": "动态库操作函数，可能用于运行时代码修改"},
            "CoreFoundation": {"CFBundleGetDataPointerForName": "可能用于运行时函数查找和修改"},
            "Security": {
                "SecItemDelete": "可能用于删除钥匙串项目",
                "SecItemCopyMatching": "可能用于读取钥匙串内容",
            },
            "any": {  # 适用于任何库
                "dlsym": "动态符号查找，可能用于运行时修改",
                "system": "执行系统命令，可能存在命令注入风险",
                "exec": "执行程序，可能存在恶意行为",
                "fork": "创建子进程，可能用于后台恶意活动",
            },
        }

        # 检查所有导入
        for imp in imports:
            lib_name = imp.library
            func_name = imp.name

            # 检查特定库的可疑函数
            if lib_name in suspicious_functions and func_name in suspicious_functions[lib_name]:
                suspicious_features.append(
                    {
                        "type": "SUSPICIOUS_IMPORT",
                        "description": f"可疑导入函数: {func_name} 来自 {lib_name}: {suspicious_functions[lib_name][func_name]}",
                        "severity": "medium",
                        "function": func_name,
                        "library": lib_name,
                    }
                )

            # 检查任何库的可疑函数
            elif "any" in suspicious_functions and func_name in suspicious_functions["any"]:
                suspicious_features.append(
                    {
                        "type": "SUSPICIOUS_IMPORT",
                        "description": f"可疑导入函数: {func_name} 来自 {lib_name}: {suspicious_functions['any'][func_name]}",
                        "severity": "medium",
                        "function": func_name,
                        "library": lib_name,
                    }
                )

        return suspicious_features

    def _check_anti_debugging(self, file_path: str) -> List[Dict[str, Any]]:
        """检查反调试技术

        Args:
            file_path: 文件路径

        Returns:
            反调试特性列表
        """
        anti_debug_features = []

        try:
            # 使用nm查找反调试相关符号
            result = subprocess.run(
                [self.nm_path, file_path], check=True, capture_output=True, text=True
            )
            output = result.stdout

            # 反调试相关函数
            anti_debug_funcs = {
                "ptrace": "进程跟踪检测",
                "sysctl": "可能用于检测调试器",
                "isatty": "终端检测，可能用于检测调试环境",
                "syscall": "可能用于间接系统调用，规避检测",
                "dladdr": "可能用于查找内存中的函数地址",
                "getppid": "父进程检测，可能用于检测调试器",
                "csops": "代码签名操作，可能用于完整性检查",
            }

            for func, desc in anti_debug_funcs.items():
                if func in output:
                    anti_debug_features.append(
                        {
                            "type": "ANTI_DEBUGGING",
                            "description": f"可能的反调试技术: {func} - {desc}",
                            "severity": "medium",
                            "function": func,
                        }
                    )

            # 检查字符串中的反调试痕迹
            strings_result = subprocess.run(
                [self.strings_path, "-a", file_path], check=True, capture_output=True, text=True
            )
            strings_output = strings_result.stdout

            anti_debug_strings = [
                "debugger",
                "ptrace",
                "DYLD_",
                "gdb",
                "lldb",
                "frida",
                "cynject",
                "cycript",
                "substrate",
            ]

            for anti_str in anti_debug_strings:
                if re.search(r"\b" + re.escape(anti_str) + r"\b", strings_output, re.IGNORECASE):
                    anti_debug_features.append(
                        {
                            "type": "ANTI_DEBUGGING_STRING",
                            "description": f"可能的反调试字符串引用: {anti_str}",
                            "severity": "low",
                            "string": anti_str,
                        }
                    )

        except subprocess.SubprocessError as e:
            logger.error(f"检查反调试技术时出错: {e}")

        return anti_debug_features

    def _check_code_signature(self, file_path: str) -> Optional[Dict[str, Any]]:
        """检查代码签名

        Args:
            file_path: 文件路径

        Returns:
            代码签名信息
        """
        signature_info = None

        try:
            # 使用codesign验证签名
            result = subprocess.run(
                [self.codesign_path, "-vv", "-d", file_path], capture_output=True, text=True
            )
            output = result.stdout + result.stderr  # codesign输出到stderr

            signature_info = {"signed": "not valid" not in output, "valid": result.returncode == 0}

            # 获取更多详细信息
            if signature_info["signed"]:
                # 提取签名标识符
                identifier_match = re.search(r"Identifier=([^\s]+)", output)
                if identifier_match:
                    signature_info["identifier"] = identifier_match.group(1)

                # 提取团队标识符
                team_match = re.search(r"TeamIdentifier=([^\s]+)", output)
                if team_match:
                    signature_info["team_id"] = team_match.group(1)

                # 提取证书信息
                cert_result = subprocess.run(
                    [self.codesign_path, "-d", "--verbose=4", file_path],
                    capture_output=True,
                    text=True,
                )
                cert_output = cert_result.stdout + cert_result.stderr

                # 提取证书通用名称
                cn_match = re.search(r"Authority=.*CN=([^,]+)", cert_output)
                if cn_match:
                    signature_info["authority"] = cn_match.group(1)

        except subprocess.SubprocessError as e:
            logger.error(f"检查代码签名时出错: {e}")
            signature_info = {"signed": False, "valid": False, "error": str(e)}

        return signature_info

    def _extract_entitlements(self, file_path: str) -> Optional[Dict[str, Any]]:
        """提取权限信息

        Args:
            file_path: 文件路径

        Returns:
            权限信息
        """
        entitlements = None

        try:
            # 使用codesign提取权限信息
            result = subprocess.run(
                [self.codesign_path, "-d", "--entitlements", ":-", file_path],
                capture_output=True,
                text=True,
            )
            output = result.stdout + result.stderr

            # 尝试解析输出为XML
            if "<?xml" in output:
                # 简单提取关键权限
                entitlements = {}

                # 提取常见权限
                entitlement_patterns = {
                    "get-task-allow": r"<key>get-task-allow</key>\s*<(true|false)/>",
                    "aps-environment": r"<key>aps-environment</key>\s*<string>([^<]+)</string>",
                    "application-identifier": r"<key>application-identifier</key>\s*<string>([^<]+)</string>",
                    "keychain-access-groups": r"<key>keychain-access-groups</key>\s*<array>(.*?)</array>",
                    "com.apple.developer.networking.vpn.api": r"<key>com.apple.developer.networking.vpn.api</key>\s*<(true|false)/>",
                    "com.apple.security.app-sandbox": r"<key>com.apple.security.app-sandbox</key>\s*<(true|false)/>",
                }

                for key, pattern in entitlement_patterns.items():
                    match = re.search(pattern, output, re.DOTALL)
                    if match:
                        if key == "keychain-access-groups":
                            # 解析数组
                            groups_xml = match.group(1)
                            groups = re.findall(r"<string>([^<]+)</string>", groups_xml)
                            entitlements[key] = groups
                        else:
                            value = match.group(1)
                            if value == "true":
                                entitlements[key] = True
                            elif value == "false":
                                entitlements[key] = False
                            else:
                                entitlements[key] = value

        except subprocess.SubprocessError as e:
            logger.error(f"提取权限信息时出错: {e}")

        return entitlements

    def _check_suspicious_entitlements(self, entitlements: Dict[str, Any]) -> List[Dict[str, Any]]:
        """检查可疑权限

        Args:
            entitlements: 权限信息

        Returns:
            可疑权限列表
        """
        suspicious = []

        # 定义可疑权限
        suspicious_entitlements = {
            "get-task-allow": {
                "value": True,
                "description": "允许其他进程附加调试器",
                "severity": "medium",
            },
            "com.apple.security.app-sandbox": {
                "value": False,
                "description": "应用程序沙盒被禁用",
                "severity": "high",
            },
            "com.apple.security.network.client": {
                "value": True,
                "description": "允许所有网络连接",
                "severity": "low",
            },
            "com.apple.private.security.container-required": {
                "value": False,
                "description": "容器要求被禁用",
                "severity": "medium",
            },
        }

        for key, values in suspicious_entitlements.items():
            if key in entitlements and entitlements[key] == values["value"]:
                suspicious.append(
                    {
                        "type": "SUSPICIOUS_ENTITLEMENT",
                        "description": f"可疑权限: {key} = {values['value']} - {values['description']}",
                        "severity": values["severity"],
                        "entitlement": key,
                        "value": values["value"],
                    }
                )

        return suspicious

    def _extract_encryption_info(self, file_path: str) -> Optional[Dict[str, Any]]:
        """提取加密信息

        Args:
            file_path: 文件路径

        Returns:
            加密信息
        """
        encryption_info = None

        try:
            # 使用otool获取加密信息
            result = subprocess.run(
                [self.otool_path, "-l", file_path], check=True, capture_output=True, text=True
            )
            output = result.stdout

            # 查找加密信息
            encryption_section = None
            if "LC_ENCRYPTION_INFO" in output:
                pattern = r"cmd\s+LC_ENCRYPTION_INFO.*?cryptid\s+(\d+).*?cryptoff\s+(\w+).*?cryptsize\s+(\w+)"
                encryption_section = re.search(pattern, output, re.DOTALL)
            elif "LC_ENCRYPTION_INFO_64" in output:
                pattern = r"cmd\s+LC_ENCRYPTION_INFO_64.*?cryptid\s+(\d+).*?cryptoff\s+(\w+).*?cryptsize\s+(\w+)"
                encryption_section = re.search(pattern, output, re.DOTALL)

            if encryption_section:
                cryptid, cryptoff, cryptsize = encryption_section.groups()

                encryption_info = {
                    "encrypted": int(cryptid) > 0,
                    "offset": int(cryptoff, 16),
                    "size": int(cryptsize, 16),
                }

        except subprocess.SubprocessError as e:
            logger.error(f"提取加密信息时出错: {e}")

        return encryption_info

    def _extract_objc_info(self, file_path: str) -> Optional[Dict[str, Any]]:
        """提取Objective-C信息

        Args:
            file_path: 文件路径

        Returns:
            Objective-C信息
        """
        objc_info = None

        try:
            # 检查Objective-C段
            result = subprocess.run(
                [self.otool_path, "-o", file_path], capture_output=True, text=True
            )

            # 如果命令成功，表示存在Objective-C信息
            if result.returncode == 0:
                output = result.stdout

                objc_info = {"has_objc": True, "classes": [], "categories": [], "protocols": []}

                # 提取类信息
                class_pattern = r"0x[0-9a-f]+\s+(\S+)\s*:"
                classes = re.findall(class_pattern, output)
                if classes:
                    # 去重
                    objc_info["classes"] = list(set(classes))

                # 提取分类信息
                category_pattern = r"Category (\S+)"
                categories = re.findall(category_pattern, output)
                if categories:
                    objc_info["categories"] = list(set(categories))

                # 提取协议信息
                protocol_pattern = r"Protocol (\S+)"
                protocols = re.findall(protocol_pattern, output)
                if protocols:
                    objc_info["protocols"] = list(set(protocols))

            else:
                # 没有Objective-C信息
                objc_info = {"has_objc": False}

        except subprocess.SubprocessError as e:
            logger.error(f"提取Objective-C信息时出错: {e}")
            objc_info = {"has_objc": False, "error": str(e)}

        return objc_info

    def _extract_swift_info(
        self,
        file_path: str,
        sections: Optional[List[BinarySection]] = None,
        symbols: Optional[List[BinarySymbol]] = None,
    ) -> Optional[Dict[str, Any]]:
        """提取Swift信息

        使用SwiftAnalyzer模块进行深度Swift分析。

        Args:
            file_path: 文件路径
            sections: 已提取的段信息（可选，避免重复解析）
            symbols: 已提取的符号信息（可选，避免重复解析）

        Returns:
            Swift分析信息字典
        """
        if not HAS_SWIFT_ANALYZER:
            logger.debug("SwiftAnalyzer模块未安装，跳过Swift分析")
            return None

        swift_info = None

        try:
            # 快速检测是否包含Swift代码
            with open(file_path, "rb") as f:
                binary_data = f.read(1024 * 1024)  # 读取前1MB进行检测

            swift_markers = [b"__swift5_", b"__swift4_", b"libswiftCore", b"$s"]
            has_swift = any(marker in binary_data for marker in swift_markers)

            if not has_swift:
                return {"has_swift": False}

            # 准备段和符号数据
            sections_dict = None
            if sections:
                sections_dict = {
                    s.name: {"offset": s.offset, "size": s.size, "address": s.address}
                    for s in sections
                }

            symbols_list = None
            if symbols:
                symbols_list = [
                    {"name": s.name, "address": s.address, "type": s.type} for s in symbols
                ]

            # 使用SwiftAnalyzer进行分析
            analyzer = SwiftAnalyzer()
            result: SwiftAnalysisResult = analyzer.analyze(
                file_path, sections=sections_dict, symbols=symbols_list
            )

            # 转换为字典格式
            swift_info = {
                "has_swift": result.has_swift,
                "swift_version": result.swift_version,
                "sections_found": result.sections_found,
                "types_count": len(result.types),
                "protocols_count": len(result.protocols),
                "conformances_count": len(result.conformances),
                "symbols_demangled": len(result.demangled_symbols),
                "uses_swift_concurrency": result.uses_swift_concurrency,
                "uses_swift_ui": result.uses_swift_ui,
                "uses_combine": result.uses_combine,
                "security_issues": result.security_issues,
                # 详细类型信息（限制数量以避免过大）
                "types": [
                    {
                        "name": t.name or t.mangled_name[:30],
                        "kind": t.kind.name if hasattr(t.kind, "name") else str(t.kind),
                        "has_generic_params": bool(t.generic_params),
                    }
                    for t in result.types[:50]  # 限制50个
                ],
                # 详细协议信息
                "protocols": [
                    {
                        "name": p.name or p.mangled_name[:30],
                        "requirements_count": len(p.requirements),
                    }
                    for p in result.protocols[:30]  # 限制30个
                ],
                # 符号还原示例
                "demangled_samples": dict(list(result.demangled_symbols.items())[:20]),
            }

            logger.info(
                f"Swift分析完成: {len(result.types)}个类型, "
                f"{len(result.protocols)}个协议, "
                f"{len(result.security_issues)}个安全问题"
            )

        except Exception as e:
            logger.error(f"提取Swift信息时出错: {e}")
            import traceback

            logger.debug(traceback.format_exc())
            swift_info = {"has_swift": False, "error": str(e)}

        return swift_info
