#!/usr/bin/env python3
"""
PE文件分析器

此模块是PE文件分析的实现，继承自BaseAnalyzer，提供PE文件的分析功能。
"""

import logging
import os
from typing import Any, Dict, List, Optional

import pefile

from src.analyzers_unified.binary.analyzers.base import BaseAnalyzer
from src.analyzers_unified.binary.plugins.plugin_manager import plugin_manager


# 设置日志
logger = logging.getLogger("binary_analyzer.pe")


class PEAnalyzer(BaseAnalyzer):
    """PE文件分析器，集成各种PE分析插件"""

    def __init__(self) -> None:
        """初始化PE分析器"""
        super().__init__("pe")
        self._load_plugins()

    def _load_plugins(self) -> None:
        """加载所有PE分析插件"""
        try:
            # 使用插件管理器加载PE插件
            self.plugins = plugin_manager.load_plugins("pe")
            logger.info(f"已加载 {len(self.plugins)} 个PE插件")
        except Exception as e:
            logger.error(f"加载PE插件时出错: {e!s}")

    def _is_valid_file(self, file_path: str) -> bool:
        """检查文件是否为有效的PE文件

        Args:
            file_path: 文件路径

        Returns:
            如果是有效的PE文件，则返回True
        """
        try:
            with open(file_path, "rb") as f:
                header = f.read(2)
                if header == b"MZ":
                    # 进一步验证
                    try:
                        pe = pefile.PE(file_path)
                        return True
                    except Exception:
                        return False
                return False
        except Exception:
            return False

    def get_pe_info(self, file_path: str) -> Dict[str, Any]:
        """获取PE文件的详细信息

        Args:
            file_path: PE文件路径

        Returns:
            包含PE文件详细信息的字典
        """
        if not self._is_valid_file(file_path):
            return {"error": "不是有效的PE文件"}

        try:
            pe = pefile.PE(file_path)
            info = {
                "machine_type": self._get_machine_type(pe.FILE_HEADER.Machine),
                "timestamp": pe.FILE_HEADER.TimeDateStamp,
                "subsystem": self._get_subsystem_type(pe.OPTIONAL_HEADER.Subsystem),
                "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
                "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                "sections": [],
                "imports": [],
                "exports": [],
            }

            # 添加节信息
            if hasattr(pe, "sections"):
                for section in pe.sections:
                    section_name = section.Name.decode("utf-8", "ignore").strip("\x00")
                    section_info = {
                        "name": section_name,
                        "virtual_address": hex(section.VirtualAddress),
                        "virtual_size": section.Misc_VirtualSize,
                        "raw_size": section.SizeOfRawData,
                        "entropy": section.get_entropy(),
                    }
                    info["sections"].append(section_info)

            # 添加导入信息
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode("utf-8", "ignore")
                    imports = []
                    for imp in entry.imports:
                        if imp.name:
                            imports.append(imp.name.decode("utf-8", "ignore"))
                    info["imports"].append({"dll": dll_name, "functions": imports})

            # 添加导出信息
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if exp.name:
                        info["exports"].append(
                            {
                                "name": exp.name.decode("utf-8", "ignore"),
                                "address": hex(pe.OPTIONAL_HEADER.ImageBase + exp.address),
                                "ordinal": exp.ordinal,
                            }
                        )

            return info
        except Exception as e:
            logger.error(f"获取PE信息时出错: {e!s}")
            return {"error": str(e)}

    def _get_machine_type(self, machine_code: int) -> str:
        """获取机器类型描述"""
        machine_types = {
            0x014C: "Intel 386",
            0x0162: "MIPS R3000",
            0x0166: "MIPS R4000",
            0x0168: "MIPS R10000",
            0x0169: "MIPS little endian WCE v2",
            0x0184: "Alpha AXP",
            0x01A2: "SH3 little endian",
            0x01A3: "SH3DSP",
            0x01A4: "SH3E little endian",
            0x01A6: "SH4 little endian",
            0x01A8: "SH5",
            0x01C0: "ARM little endian",
            0x01C2: "Thumb",
            0x01C4: "ARM Thumb-2",
            0x01D3: "AM33",
            0x01F0: "PowerPC little endian",
            0x01F1: "PowerPC with floating point support",
            0x0200: "Intel IA64",
            0x0266: "MIPS16",
            0x0366: "MIPS with FPU",
            0x0466: "MIPS16 with FPU",
            0x0520: "Infineon TriCore",
            0x0CEF: "CEF",
            0x0EBC: "EFI Byte Code",
            0x8664: "AMD64",
            0x9041: "M32R",
            0xAA64: "ARM64 little endian",
            0xC0EE: "CEE",
        }
        return machine_types.get(machine_code, f"Unknown (0x{machine_code:04x})")

    def _get_subsystem_type(self, subsystem_code: int) -> str:
        """获取子系统类型描述"""
        subsystem_types = {
            0: "Unknown",
            1: "Native",
            2: "Windows GUI",
            3: "Windows Console",
            5: "OS/2 Console",
            7: "POSIX Console",
            9: "Windows CE GUI",
            10: "EFI Application",
            11: "EFI Boot Service Driver",
            12: "EFI Runtime Driver",
            13: "EFI ROM",
            14: "XBOX",
            16: "Windows Boot Application",
        }
        return subsystem_types.get(subsystem_code, f"Unknown (0x{subsystem_code:x})")
