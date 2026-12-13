#!/usr/bin/env python3
"""
PE文件适配器模块

此模块提供了PE (Portable Executable) 二进制文件格式的分析适配器。
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from src.core.adapters.specialized_adapters import BinaryFormatAdapter


logger = logging.getLogger(__name__)


class PEAdapter(BinaryFormatAdapter):
    """PE文件格式适配器，用于分析Windows可执行文件"""

    def __init__(self, **kwargs: Any) -> None:
        """初始化PE适配器

        Args:
            **kwargs: 额外参数
        """
        super().__init__("pe")
        self.analysis_depth = kwargs.get("analysis_depth", "standard")
        self.use_cache = kwargs.get("use_cache", True)
        self.cache_dir = kwargs.get("cache_dir", "analysis_cache")
        self.dependencies_checked = False

        # 可选的AI服务
        self.ai_service = kwargs.get("ai_service")

        # 确保缓存目录存在
        if self.use_cache:
            os.makedirs(self.cache_dir, exist_ok=True)

    async def initialize(self) -> bool:
        """初始化适配器

        Returns:
            初始化是否成功
        """
        # 检查依赖工具
        if not await self._check_dependencies():
            logger.error("初始化PE适配器失败：缺少必要工具")
            return False

        logger.info("PE适配器初始化完成")
        return True

    async def _check_dependencies(self) -> bool:
        """检查依赖工具

        Returns:
            是否所有依赖工具都可用
        """
        if self.dependencies_checked:
            return True

        # 检查必要的工具
        tools = ["file", "strings"]
        missing = []

        for tool in tools:
            process = await asyncio.create_subprocess_exec(
                "which", tool, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                missing.append(tool)

        if missing:
            logger.error(f"缺少必要工具: {', '.join(missing)}")
            return False

        # 检查Python依赖
        try:
            import pefile
        except ImportError:
            logger.error("缺少Python依赖: pefile，请安装 pip install pefile")
            return False

        self.dependencies_checked = True
        return True

    def can_analyze(self, file_path: str) -> bool:
        """检查是否能分析给定文件

        Args:
            file_path: 文件路径

        Returns:
            是否可以分析
        """
        try:
            # 使用detect_file_type替代os.popen("file")
            from src.utils.binary_strings import detect_file_type

            result = detect_file_type(file_path)
            return "PE32" in result or "MS Windows" in result
        except Exception as e:
            logger.error(f"检查文件类型时出错: {e}")
            return False

    async def analyze(
        self, file_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """分析PE文件

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        options = options or {}

        # 检查文件是否存在
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return {"error": f"文件不存在: {file_path}"}

        # 检查是否为PE文件
        if not self.can_analyze(file_path):
            logger.error(f"不是PE文件: {file_path}")
            return {"error": f"不是PE文件: {file_path}"}

        # 获取分析深度
        depth = options.get("analysis_depth", self.analysis_depth)

        # 检查缓存
        if self.use_cache and not options.get("skip_cache", False):
            cache_result = await self._get_from_cache(file_path, depth)
            if cache_result:
                logger.info(f"从缓存获取分析结果: {file_path}")
                return cache_result

        try:
            # 基本文件信息
            file_info = await self._get_file_info(file_path)

            # PE头信息
            pe_header = await self._get_pe_header(file_path)

            # 区段信息
            sections = await self._get_sections(file_path)

            # 导入表
            imports = await self._get_imports(file_path)

            # 导出表
            exports = await self._get_exports(file_path)

            # 资源信息
            resources = await self._get_resources(file_path)

            # 安全特性
            security_features = await self._get_security_features(file_path)

            # 基本结果
            result = {
                "file_type": "PE",
                "analyzer": "PEAdapter",
                "analysis_time": self._get_timestamp(),
                "file_info": file_info,
                "pe_header": pe_header,
                "security_features": security_features,
            }

            # 根据分析深度添加额外信息
            if depth in ("standard", "deep"):
                result["sections"] = sections
                result["imports"] = imports
                result["exports"] = exports

                # 提取字符串
                result["strings"] = await self._get_strings(file_path)[:200]  # 限制数量

            # 深度分析
            if depth == "deep":
                result["resources"] = resources

                # 获取加密信息
                result["crypto_info"] = await self._get_crypto_info(file_path)

                # 获取编译器信息
                result["compiler_info"] = await self._get_compiler_info(file_path)

                # 版本信息
                result["version_info"] = await self._get_version_info(file_path)

                # 数字签名
                result["signature"] = await self._get_signature(file_path)

                # 漏洞扫描（如果启用）
                if options.get("vulnerability_scan", False):
                    result["vulnerabilities"] = await self._scan_vulnerabilities(file_path)

                # AI增强分析（如果启用且AI服务可用）
                if options.get("ai_enhanced", False) and self.ai_service:
                    ai_analysis = await self._perform_ai_analysis(file_path, result)
                    result["ai_analysis"] = ai_analysis

            # 保存到缓存
            if self.use_cache:
                await self._save_to_cache(file_path, depth, result)

            return result
        except Exception as e:
            logger.error(f"分析PE文件时出错: {file_path} - {e}")
            return {"error": str(e)}

    async def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """获取文件基本信息

        Args:
            file_path: 文件路径

        Returns:
            文件信息
        """
        # 获取文件大小
        size = os.path.getsize(file_path)

        # 计算文件哈希
        md5 = hashlib.md5(usedforsecurity=False)
        sha1 = hashlib.sha1(usedforsecurity=False)
        sha256 = hashlib.sha256()

        with open(file_path, "rb") as f:
            data = f.read()
            md5.update(data)
            sha1.update(data)
            sha256.update(data)

        # 使用file命令获取文件类型
        process = await asyncio.create_subprocess_exec(
            "file", file_path, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        file_type = stdout.decode().strip()

        return {
            "name": os.path.basename(file_path),
            "path": os.path.abspath(file_path),
            "size": size,
            "md5": md5.hexdigest(),
            "sha1": sha1.hexdigest(),
            "sha256": sha256.hexdigest(),
            "file_type": file_type,
            "last_modified": os.path.getmtime(file_path),
        }

    async def _get_pe_header(self, file_path: str) -> Dict[str, Any]:
        """获取PE头信息

        Args:
            file_path: 文件路径

        Returns:
            PE头信息
        """
        try:
            # 使用pefile库分析PE文件
            import pefile

            pe = pefile.PE(file_path)

            # 提取基本头信息
            header_info = {
                "machine": hex(pe.FILE_HEADER.Machine),
                "machine_type": self._get_machine_type(pe.FILE_HEADER.Machine),
                "timestamp": hex(pe.FILE_HEADER.TimeDateStamp),
                "timestamp_readable": self._get_timestamp_from_pe(pe.FILE_HEADER.TimeDateStamp),
                "characteristics": hex(pe.FILE_HEADER.Characteristics),
                "characteristics_flags": self._get_characteristics_flags(
                    pe.FILE_HEADER.Characteristics
                ),
                "number_of_sections": pe.FILE_HEADER.NumberOfSections,
                "size_of_optional_header": pe.FILE_HEADER.SizeOfOptionalHeader,
            }

            # 可选头信息
            if hasattr(pe, "OPTIONAL_HEADER"):
                header_info.update(
                    {
                        "subsystem": hex(pe.OPTIONAL_HEADER.Subsystem),
                        "subsystem_type": self._get_subsystem_type(pe.OPTIONAL_HEADER.Subsystem),
                        "dll_characteristics": hex(pe.OPTIONAL_HEADER.DllCharacteristics),
                        "dll_characteristics_flags": self._get_dll_characteristics(
                            pe.OPTIONAL_HEADER.DllCharacteristics
                        ),
                        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
                        "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
                        "file_alignment": pe.OPTIONAL_HEADER.FileAlignment,
                        "section_alignment": pe.OPTIONAL_HEADER.SectionAlignment,
                        "stack_reserve_size": pe.OPTIONAL_HEADER.SizeOfStackReserve,
                        "heap_reserve_size": pe.OPTIONAL_HEADER.SizeOfHeapReserve,
                    }
                )

                # 32位或64位
                header_info["bitness"] = 64 if pe.OPTIONAL_HEADER.Magic == 0x20B else 32

            return header_info

        except ImportError:
            logger.error("缺少Python依赖: pefile")
            return {"error": "缺少Python依赖: pefile"}
        except Exception as e:
            logger.error(f"分析PE头时出错: {e}")
            return {"error": str(e)}

    def _get_machine_type(self, machine: int) -> str:
        """获取机器类型描述

        Args:
            machine: 机器类型代码

        Returns:
            机器类型描述
        """
        machine_types = {
            0x0: "未知",
            0x1D3: "Matsushita AM33",
            0x8664: "x64",
            0x1C0: "ARM LE",
            0x1C4: "ARMv7",
            0xAA64: "ARM64",
            0xEBC: "EFI字节码",
            0x14C: "Intel 386",
            0x200: "Intel Itanium",
            0x9041: "Mitsubishi M32R",
            0x266: "MIPS16",
            0x366: "MIPS with FPU",
            0x466: "MIPS16 with FPU",
            0x1F0: "PowerPC LE",
            0x1F1: "PowerPC with FP",
            0x166: "MIPS LE",
            0x5032: "RISC-V 32-bit",
            0x5064: "RISC-V 64-bit",
            0x5128: "RISC-V 128-bit",
            0x1A2: "Hitachi SH3",
            0x1A3: "Hitachi SH3 DSP",
            0x1A6: "Hitachi SH4",
            0x1A8: "Hitachi SH5",
            0x1C2: "ARM or Thumb",
            0x169: "MIPS little-endian WCE v2",
        }
        return machine_types.get(machine, f"未知 ({hex(machine)})")

    def _get_timestamp_from_pe(self, timestamp: int) -> str:
        """将PE时间戳转换为可读时间

        Args:
            timestamp: PE时间戳

        Returns:
            可读时间
        """
        import datetime

        try:
            dt = datetime.datetime.fromtimestamp(timestamp)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            return "无效时间戳"

    def _get_characteristics_flags(self, characteristics: int) -> List[str]:
        """获取文件特性标志描述

        Args:
            characteristics: 特性标志

        Returns:
            特性标志描述列表
        """
        flags = []
        characteristics_map = {
            0x0001: "可重定位文件",
            0x0002: "可执行文件",
            0x0004: "行号已被移除",
            0x0008: "符号表已被移除",
            0x0010: "大端字节序",
            0x0020: "小端字节序",
            0x0080: "32位字",
            0x0100: "调试信息已被移除",
            0x0200: "可从可移动媒体运行",
            0x0400: "可从网络运行",
            0x0800: "系统文件",
            0x1000: "DLL文件",
            0x2000: "仅在单处理器上运行",
            0x4000: "大端字节序",
            0x8000: "字节序不确定",
        }

        for flag, desc in characteristics_map.items():
            if characteristics & flag:
                flags.append(desc)

        return flags

    def _get_subsystem_type(self, subsystem: int) -> str:
        """获取子系统类型描述

        Args:
            subsystem: 子系统类型代码

        Returns:
            子系统类型描述
        """
        subsystem_types = {
            0: "未知",
            1: "本机",
            2: "Windows GUI",
            3: "Windows CUI (控制台)",
            5: "OS/2 CUI",
            7: "POSIX CUI",
            8: "Windows CE",
            9: "EFI 应用程序",
            10: "EFI 引导服务驱动程序",
            11: "EFI 运行时驱动程序",
            12: "EFI ROM",
            13: "XBOX",
            14: "Windows Boot Application",
        }
        return subsystem_types.get(subsystem, f"未知 ({hex(subsystem)})")

    def _get_dll_characteristics(self, characteristics: int) -> List[str]:
        """获取DLL特性标志描述

        Args:
            characteristics: DLL特性标志

        Returns:
            DLL特性标志描述列表
        """
        flags = []
        characteristics_map = {
            0x0020: "高熵ASLR",
            0x0040: "DLL可以在加载时重定位",
            0x0080: "代码完整性强制",
            0x0100: "不可隔离",
            0x0200: "不执行DEP",
            0x0400: "不绑定",
            0x0800: "WDM驱动程序",
            0x1000: "仅支持终端服务器感知",
            0x2000: "控制流保护",
            0x4000: "不使用结构化异常处理(SEH)",
            0x8000: "不使用绑定导入",
        }

        for flag, desc in characteristics_map.items():
            if characteristics & flag:
                flags.append(desc)

        return flags

    async def _get_sections(self, file_path: str) -> List[Dict[str, Any]]:
        """获取PE区段信息

        Args:
            file_path: 文件路径

        Returns:
            区段信息列表
        """
        try:
            # 使用pefile库分析PE文件
            import pefile

            pe = pefile.PE(file_path)

            sections = []
            for section in pe.sections:
                section_name = section.Name.decode("utf-8", "ignore").strip("\x00")

                # 计算熵值（用于检测加壳/加密）
                entropy = section.get_entropy()

                sections.append(
                    {
                        "name": section_name,
                        "virtual_address": hex(section.VirtualAddress),
                        "virtual_size": section.Misc_VirtualSize,
                        "raw_data_size": section.SizeOfRawData,
                        "raw_data_pointer": hex(section.PointerToRawData),
                        "characteristics": hex(section.Characteristics),
                        "characteristics_flags": self._get_section_characteristics(
                            section.Characteristics
                        ),
                        "entropy": round(entropy, 4),
                        "is_packed": entropy > 7.0,  # 熵值大于7通常表示区段被加密或压缩
                    }
                )

            return sections

        except ImportError:
            logger.error("缺少Python依赖: pefile")
            return []
        except Exception as e:
            logger.error(f"分析PE区段时出错: {e}")
            return []

    def _get_section_characteristics(self, characteristics: int) -> List[str]:
        """获取区段特性标志描述

        Args:
            characteristics: 区段特性标志

        Returns:
            区段特性标志描述列表
        """
        flags = []
        characteristics_map = {
            0x00000020: "代码",
            0x00000040: "初始化数据",
            0x00000080: "未初始化数据",
            0x02000000: "可丢弃",
            0x04000000: "不可缓存",
            0x08000000: "不可分页",
            0x10000000: "共享",
            0x20000000: "可执行",
            0x40000000: "可读",
            0x80000000: "可写",
        }

        for flag, desc in characteristics_map.items():
            if characteristics & flag:
                flags.append(desc)

        return flags

    async def _get_imports(self, file_path: str) -> Dict[str, List[Dict[str, Any]]]:
        """获取导入表信息

        Args:
            file_path: 文件路径

        Returns:
            导入表信息字典
        """
        try:
            # 使用pefile库分析PE文件
            import pefile

            pe = pefile.PE(file_path)

            imports = {}

            # 确保存在导入目录
            if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                return {}

            # 遍历导入DLL
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", "ignore") if entry.dll else "未知"

                imports[dll_name] = []

                # 遍历导入函数
                for imp in entry.imports:
                    func_name = (
                        imp.name.decode("utf-8", "ignore") if imp.name else f"Ordinal {imp.ordinal}"
                    )

                    imports[dll_name].append(
                        {
                            "name": func_name,
                            "address": hex(imp.address),
                            "ordinal": imp.ordinal if imp.ordinal else None,
                        }
                    )

            return imports

        except ImportError:
            logger.error("缺少Python依赖: pefile")
            return {}
        except Exception as e:
            logger.error(f"分析PE导入表时出错: {e}")
            return {}

    async def _get_exports(self, file_path: str) -> List[Dict[str, Any]]:
        """获取导出表信息

        Args:
            file_path: 文件路径

        Returns:
            导出表信息列表
        """
        try:
            # 使用pefile库分析PE文件
            import pefile

            pe = pefile.PE(file_path)

            exports = []

            # 确保存在导出目录
            if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                return []

            # 导出库名称
            export_dir = pe.DIRECTORY_ENTRY_EXPORT.struct
            dll_name = pe.get_string_at_rva(export_dir.Name).decode("utf-8", "ignore")

            # 遍历导出函数
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                func_name = (
                    exp.name.decode("utf-8", "ignore") if exp.name else f"Ordinal {exp.ordinal}"
                )

                exports.append(
                    {
                        "name": func_name,
                        "address": hex(pe.OPTIONAL_HEADER.ImageBase + exp.address),
                        "ordinal": exp.ordinal,
                        "rva": hex(exp.address),
                        "forwarder": (
                            exp.forwarder.decode("utf-8", "ignore") if exp.forwarder else None
                        ),
                    }
                )

            return exports

        except ImportError:
            logger.error("缺少Python依赖: pefile")
            return []
        except Exception as e:
            logger.error(f"分析PE导出表时出错: {e}")
            return []

    async def _get_resources(self, file_path: str) -> Dict[str, Any]:
        """获取资源信息

        Args:
            file_path: 文件路径

        Returns:
            资源信息字典
        """
        try:
            # 使用pefile库分析PE文件
            import pefile

            pe = pefile.PE(file_path)

            resources = {"count": 0, "types": {}, "entries": []}

            # 确保存在资源目录
            if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                return resources

            # 资源类型ID到名称的映射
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

            # 遍历资源类型
            for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                # 获取资源类型名称
                if resource_type.id is not None:
                    type_id = resource_type.id
                    type_name = resource_types.get(type_id, f"类型 {type_id}")
                else:
                    type_name = resource_type.name.decode("utf-8", "ignore")
                    type_id = None

                # 初始化资源类型计数
                resources["types"][type_name] = {"count": 0, "size": 0}

                # 遍历资源名称
                for resource_name in resource_type.directory.entries:
                    # 遍历语言
                    for resource_lang in resource_name.directory.entries:
                        # 获取资源数据
                        resource_data = pe.get_data(
                            resource_lang.data.struct.OffsetToData, resource_lang.data.struct.Size
                        )

                        # 更新资源类型计数
                        resources["types"][type_name]["count"] += 1
                        resources["types"][type_name]["size"] += resource_lang.data.struct.Size
                        resources["count"] += 1

                        # 添加资源条目
                        entry = {
                            "type": type_name,
                            "type_id": type_id,
                            "name": (
                                resource_name.name.decode("utf-8", "ignore")
                                if resource_name.name
                                else resource_name.id
                            ),
                            "language": resource_lang.id,
                            "size": resource_lang.data.struct.Size,
                            "offset": resource_lang.data.struct.OffsetToData,
                            "data_preview": resource_data[:20].hex() if resource_data else None,
                        }

                        resources["entries"].append(entry)

            return resources

        except ImportError:
            logger.error("缺少Python依赖: pefile")
            return {"count": 0, "types": {}, "entries": []}
        except Exception as e:
            logger.error(f"分析PE资源时出错: {e}")
            return {"count": 0, "types": {}, "entries": []}

    async def _get_security_features(self, file_path: str) -> Dict[str, Any]:
        """获取安全特性

        Args:
            file_path: 文件路径

        Returns:
            安全特性字典
        """
        try:
            # 使用pefile库分析PE文件
            import pefile

            pe = pefile.PE(file_path)

            security = {
                "aslr": False,
                "dep": False,
                "seh": True,
                "cfg": False,
                "isolation": True,
                "integrity_checks": False,
                "authenticode": False,
                "high_entropy_aslr": False,
                "force_integrity": False,
                "dotnet": False,
            }

            # 检查ASLR和DEP
            if hasattr(pe, "OPTIONAL_HEADER"):
                # ASLR - DLL可以在加载时重定位
                if pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040:
                    security["aslr"] = True

                # DEP - 不执行数据保护
                if not (pe.OPTIONAL_HEADER.DllCharacteristics & 0x0200):
                    security["dep"] = True

                # SEH - 不使用结构化异常处理
                if pe.OPTIONAL_HEADER.DllCharacteristics & 0x4000:
                    security["seh"] = False

                # CFG - 控制流保护
                if pe.OPTIONAL_HEADER.DllCharacteristics & 0x2000:
                    security["cfg"] = True

                # 隔离 - 不可隔离（相反）
                if pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100:
                    security["isolation"] = False

                # 高熵ASLR
                if pe.OPTIONAL_HEADER.DllCharacteristics & 0x0020:
                    security["high_entropy_aslr"] = True

                # 强制完整性检查
                if pe.OPTIONAL_HEADER.DllCharacteristics & 0x0080:
                    security["force_integrity"] = True
                    security["integrity_checks"] = True

            # 检查是否有Authenticode签名
            if (
                hasattr(pe, "DIRECTORY_ENTRY_SECURITY")
                and pe.DIRECTORY_ENTRY_SECURITY.struct.VirtualAddress != 0
            ):
                security["authenticode"] = True

            # 检查是否为.NET程序
            if (
                hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR")
                and pe.DIRECTORY_ENTRY_COM_DESCRIPTOR.struct.VirtualAddress != 0
            ):
                security["dotnet"] = True

            return security

        except ImportError:
            logger.error("缺少Python依赖: pefile")
            return {"error": "缺少Python依赖: pefile"}
        except Exception as e:
            logger.error(f"分析PE安全特性时出错: {e}")
            return {"error": str(e)}

    async def _get_strings(self, file_path: str) -> List[str]:
        """获取文件中的字符串

        Args:
            file_path: 文件路径

        Returns:
            字符串列表
        """
        strings = []

        try:
            # 使用strings命令提取字符串
            process = await asyncio.create_subprocess_exec(
                "strings", file_path, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.warning(f"获取字符串失败: {stderr.decode()}")
                return strings

            # 过滤字符串
            for s in stdout.decode().splitlines():
                s = s.strip()
                if len(s) >= 4:  # 忽略太短的字符串
                    strings.append(s)

            # 尝试提取Unicode字符串（PE文件特有）
            try:
                import pefile

                pe = pefile.PE(file_path)

                # 读取文件数据
                with open(file_path, "rb") as f:
                    data = f.read()

                # 查找.data和.rdata段
                for section in pe.sections:
                    section_name = section.Name.decode("utf-8", "ignore").strip("\x00")
                    if section_name in [".data", ".rdata", ".rsrc", ".text"]:
                        # 提取段数据
                        section_data = data[
                            section.PointerToRawData : section.PointerToRawData
                            + section.SizeOfRawData
                        ]

                        # 查找UTF-16 LE编码的字符串
                        unicode_strings = re.findall(b"(?:[\x20-\x7e]\x00){4,}", section_data)
                        for uni_str in unicode_strings:
                            try:
                                # 解码UTF-16 LE
                                decoded = uni_str.decode("utf-16-le")
                                if len(decoded) >= 4 and decoded not in strings:
                                    strings.append(decoded)
                            except Exception:
                                pass
            except ImportError:
                pass
            except Exception as e:
                logger.debug(f"提取Unicode字符串时出错: {e}")

        except Exception as e:
            logger.warning(f"获取字符串时出错: {e}")

        return strings

    async def _get_crypto_info(self, file_path: str) -> Dict[str, Any]:
        """获取加密相关信息

        Args:
            file_path: 文件路径

        Returns:
            加密信息字典
        """
        crypto_info = {
            "crypto_apis": [],
            "crypto_constants": [],
            "potential_keys": [],
            "encrypted_sections": [],
        }

        try:
            # 获取已知的加密API
            crypto_apis = [
                "CryptAcquireContext",
                "CryptCreateHash",
                "CryptDecrypt",
                "CryptDeriveKey",
                "CryptDestroyHash",
                "CryptDestroyKey",
                "CryptEncrypt",
                "CryptExportKey",
                "CryptGenKey",
                "CryptGenRandom",
                "CryptGetKeyParam",
                "CryptGetProvParam",
                "CryptGetUserKey",
                "CryptHashData",
                "CryptHashSessionKey",
                "CryptImportKey",
                "CryptReleaseContext",
                "CryptSetKeyParam",
                "CryptSetProvParam",
                "CryptSignHash",
                "CryptVerifySignature",
                "BCryptOpenAlgorithmProvider",
                "BCryptCloseAlgorithmProvider",
                "BCryptCreateHash",
                "BCryptDecrypt",
                "BCryptDeriveKey",
                "BCryptDestroyHash",
                "BCryptDestroyKey",
                "BCryptEncrypt",
                "BCryptExportKey",
                "BCryptFinalizeKeyPair",
                "BCryptFinishHash",
                "BCryptGenerateKeyPair",
                "BCryptGenerateSymmetricKey",
                "BCryptGenRandom",
                "BCryptGetProperty",
                "BCryptHashData",
                "BCryptImportKey",
                "BCryptSecretAgreement",
                "OpenSSL",
                "EVP_EncryptInit",
                "EVP_DecryptInit",
                "EVP_DigestInit",
                "EVP_CIPHER",
                "AES_set_encrypt_key",
                "AES_encrypt",
                "AES_decrypt",
                "InitializeSecurityContext",
                "EncryptMessage",
                "DecryptMessage",
                "CAPICOM",
            ]

            # 获取已知的加密常量
            crypto_constants = [
                "AES",
                "DES",
                "3DES",
                "RC4",
                "RC5",
                "RC6",
                "Rijndael",
                "Blowfish",
                "Twofish",
                "SHA1",
                "SHA256",
                "SHA512",
                "MD5",
                "RSA",
                "DSA",
                "ECDSA",
                "CALG_AES",
                "CALG_DES",
                "CALG_3DES",
                "CALG_RC4",
                "CALG_RC2",
                "CALG_SHA",
                "CALG_SHA1",
                "CALG_MD5",
                "CALG_RSA_SIGN",
                "CALG_DSS_SIGN",
            ]

            # 检查导入表中的加密API
            try:
                import pefile

                pe = pefile.PE(file_path)

                if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                    for entry in pe.DIRECTORY_ENTRY_IMPORT:
                        for imp in entry.imports:
                            if imp.name:
                                name = imp.name.decode("utf-8", "ignore")
                                if any(api in name for api in crypto_apis):
                                    if name not in crypto_info["crypto_apis"]:
                                        crypto_info["crypto_apis"].append(name)
            except Exception as e:
                logger.debug(f"检查加密API时出错: {e}")

            # 检查文件中的加密常量
            strings = await self._get_strings(file_path)
            for s in strings:
                if any(const in s for const in crypto_constants):
                    if s not in crypto_info["crypto_constants"]:
                        crypto_info["crypto_constants"].append(s)

            # 检查可能是加密密钥的字符串
            key_patterns = [
                r"[A-Za-z0-9+/]{32,}[=]{0,2}",  # Base64编码的密钥
                r"[0-9a-fA-F]{32,}",  # 十六进制密钥
                r'key["\']\s*:\s*["\']([^"\']+)["\']',  # JSON/配置文件中的键
                r'password["\']\s*:\s*["\']([^"\']+)["\']',  # 密码
                r'secret["\']\s*:\s*["\']([^"\']+)["\']',  # 秘密
                r'api[_-]?key["\']\s*[:=]\s*["\']([^"\']+)["\']',  # API密钥
            ]

            for s in strings:
                for pattern in key_patterns:
                    matches = re.finditer(pattern, s, re.IGNORECASE)
                    for match in matches:
                        matched_str = match.group(0)
                        if matched_str not in crypto_info["potential_keys"]:
                            crypto_info["potential_keys"].append(matched_str)

            # 检查加密区段（高熵值）
            try:
                for section in pe.sections:
                    section_name = section.Name.decode("utf-8", "ignore").strip("\x00")
                    entropy = section.get_entropy()

                    # 熵值大于7.5通常表示高度压缩或加密
                    if entropy > 7.5:
                        crypto_info["encrypted_sections"].append(
                            {
                                "name": section_name,
                                "entropy": round(entropy, 4),
                                "size": section.SizeOfRawData,
                            }
                        )
            except Exception as e:
                logger.debug(f"检查加密区段时出错: {e}")

            return crypto_info

        except Exception as e:
            logger.error(f"获取加密信息时出错: {e}")
            return crypto_info

    async def _get_compiler_info(self, file_path: str) -> Dict[str, str]:
        """获取编译器信息

        Args:
            file_path: 文件路径

        Returns:
            编译器信息字典
        """
        compiler_info = {"compiler": "未知", "linker": "未知", "compilation_date": "未知"}

        try:
            # 常见编译器特征
            compiler_signatures = {
                "Microsoft Visual C++": [
                    r"Microsoft Visual C\+\+",
                    r"MSVC_Runtime",
                    r"MSVCP\d+\.dll",
                    r"VCRUNTIME\d+\.dll",
                ],
                "MinGW/GCC": [r"MinGW", r"GCC:", r"gcc", r"libgcc"],
                "Borland C++": [r"Borland C\+\+", r"borlndmm\.dll"],
                "Delphi": [r"Delphi", r"PACKAGEINFO"],
                "Go": [r"go\d+\.\d+\.", r"golang"],
                "Rust": [r"rustc", r"rust"],
                ".NET": [r"\.NET Framework", r"mscoree\.dll"],
                "PyInstaller": [
                    r"PyInstaller",
                    r"pyi-windows-manifest-filename",
                    r"pyi-bootloader",
                ],
                "UPX Packed": [r"UPX\d", r"UPX!"],
            }

            # 从字符串中查找编译器信息
            strings = await self._get_strings(file_path)

            for compiler, patterns in compiler_signatures.items():
                for pattern in patterns:
                    for s in strings:
                        if re.search(pattern, s, re.IGNORECASE):
                            compiler_info["compiler"] = compiler
                            break

                    if compiler_info["compiler"] != "未知":
                        break

            # 查找编译日期（尝试识别时间戳字符串）
            date_patterns = [
                r"\d{1,2}/\d{1,2}/\d{4}",
                r"\d{4}/\d{1,2}/\d{1,2}",
                r"\w{3}\s+\d{1,2}\s+\d{4}",
                r"\d{1,2}\s+\w{3}\s+\d{4}",
            ]

            for pattern in date_patterns:
                for s in strings:
                    match = re.search(pattern, s)
                    if match:
                        compiler_info["compilation_date"] = match.group(0)
                        break

                if compiler_info["compilation_date"] != "未知":
                    break

            # 检查PE标头中的时间戳
            if compiler_info["compilation_date"] == "未知":
                try:
                    import pefile

                    pe = pefile.PE(file_path)

                    timestamp = pe.FILE_HEADER.TimeDateStamp
                    compiler_info["compilation_date"] = self._get_timestamp_from_pe(timestamp)
                except Exception:
                    pass

            return compiler_info

        except Exception as e:
            logger.error(f"获取编译器信息时出错: {e}")
            return compiler_info

    async def _get_version_info(self, file_path: str) -> Dict[str, Any]:
        """获取版本信息

        Args:
            file_path: 文件路径

        Returns:
            版本信息字典
        """
        version_info = {}

        try:
            import pefile

            pe = pefile.PE(file_path)

            # 确保存在版本资源
            if not hasattr(pe, "VS_VERSIONINFO"):
                # 尝试手动提取版本信息
                if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                    for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                        if resource_type.id == 16:  # 版本资源类型
                            for resource_name in resource_type.directory.entries:
                                for resource_lang in resource_name.directory.entries:
                                    # 获取版本资源数据
                                    version_data = pe.get_data(
                                        resource_lang.data.struct.OffsetToData,
                                        resource_lang.data.struct.Size,
                                    )
                                    # 这里需要专门的版本资源解析，简化起见，我们仅记录存在
                                    version_info["has_version_resource"] = True
                return version_info

            # 创建版本信息字典
            version_info = {}

            # 提取固定文件信息
            if hasattr(pe, "VS_FIXEDFILEINFO"):
                fixed_info = pe.VS_FIXEDFILEINFO

                # 版本号
                version_info["file_version"] = (
                    f"{fixed_info.FileVersionMS >> 16}.{fixed_info.FileVersionMS & 0xFFFF}.{fixed_info.FileVersionLS >> 16}.{fixed_info.FileVersionLS & 0xFFFF}"
                )
                version_info["product_version"] = (
                    f"{fixed_info.ProductVersionMS >> 16}.{fixed_info.ProductVersionMS & 0xFFFF}.{fixed_info.ProductVersionLS >> 16}.{fixed_info.ProductVersionLS & 0xFFFF}"
                )

                # 文件标志
                flags = []
                if fixed_info.FileFlags & 0x1:
                    flags.append("调试")
                if fixed_info.FileFlags & 0x2:
                    flags.append("预发布")
                if fixed_info.FileFlags & 0x4:
                    flags.append("补丁")
                if fixed_info.FileFlags & 0x8:
                    flags.append("私有版本")
                if fixed_info.FileFlags & 0x10:
                    flags.append("特殊版本")

                version_info["file_flags"] = flags

                # 文件类型
                file_types = {
                    0x1: "应用程序",
                    0x2: "DLL",
                    0x3: "设备驱动程序",
                    0x4: "字体",
                    0x5: "虚拟设备驱动程序",
                    0x7: "静态链接库",
                }
                version_info["file_type"] = file_types.get(fixed_info.FileType, "未知")

                # 操作系统
                os_types = {0x1: "DOS", 0x2: "OS/2 16位", 0x3: "OS/2 32位", 0x4: "Windows NT"}
                version_info["os_type"] = os_types.get(fixed_info.FileOS & 0xF, "未知")

            # 提取字符串信息
            if hasattr(pe, "FileInfo"):
                for file_info in pe.FileInfo:
                    for info in file_info:
                        if not hasattr(info, "StringTable"):
                            continue

                        for string_table in info.StringTable:
                            for key, value in string_table.entries.items():
                                key_str = key.decode("utf-8", "ignore")
                                value_str = value.decode("utf-8", "ignore")

                                if key_str and value_str:
                                    version_info[key_str] = value_str

            return version_info

        except ImportError:
            logger.error("缺少Python依赖: pefile")
            return version_info
        except Exception as e:
            logger.error(f"获取版本信息时出错: {e}")
            return version_info

    async def _get_signature(self, file_path: str) -> Dict[str, Any]:
        """获取数字签名信息

        Args:
            file_path: 文件路径

        Returns:
            签名信息字典
        """
        signature_info = {
            "is_signed": False,
            "signature_verification": "未验证",
            "signer": "未知",
            "signing_time": "未知",
            "certificate_info": {},
        }

        try:
            import pefile

            pe = pefile.PE(file_path)

            # 检查证书目录是否存在
            if (
                hasattr(pe, "DIRECTORY_ENTRY_SECURITY")
                and pe.DIRECTORY_ENTRY_SECURITY.struct.VirtualAddress != 0
            ):
                signature_info["is_signed"] = True

                # 通常需要特定工具验证签名，在此只能简单标记存在
                signature_info["signature_verification"] = "存在签名但未验证"

                # 提取证书中的信息需要专门的解析工具，这里简化处理
                signature_info["certificate_info"] = {
                    "presence": "存在证书",
                    "size": pe.DIRECTORY_ENTRY_SECURITY.struct.Size,
                    "note": "要查看详细证书信息，请使用专用的证书查看工具",
                }

            return signature_info

        except ImportError:
            logger.error("缺少Python依赖: pefile")
            return signature_info
        except Exception as e:
            logger.error(f"获取签名信息时出错: {e}")
            return signature_info

    async def _scan_vulnerabilities(self, file_path: str) -> List[Dict[str, Any]]:
        """扫描漏洞

        Args:
            file_path: 文件路径

        Returns:
            漏洞列表
        """
        vulnerabilities = []

        try:
            # 获取安全特性
            security = await self._get_security_features(file_path)

            # 根据安全特性判断
            if not security.get("aslr", False):
                vulnerabilities.append(
                    {
                        "name": "缺少ASLR保护",
                        "severity": "高",
                        "description": "没有地址空间布局随机化，使二进制文件容易受到内存利用攻击",
                        "mitigation": "使用支持ASLR的编译器选项重新编译",
                    }
                )

            if not security.get("dep", False):
                vulnerabilities.append(
                    {
                        "name": "缺少DEP保护",
                        "severity": "高",
                        "description": "没有数据执行保护，允许执行存储在数据段的代码",
                        "mitigation": "使用/NXCOMPAT链接器选项重新编译",
                    }
                )

            if security.get("seh", False) and not security.get("aslr", False):
                vulnerabilities.append(
                    {
                        "name": "SEH覆盖风险",
                        "severity": "高",
                        "description": "结构化异常处理与缺乏ASLR相结合，增加了SEH覆盖攻击的风险",
                        "mitigation": "使用/SAFESEH链接器选项重新编译，并启用ASLR",
                    }
                )

            if (
                not security.get("cfg", False)
                and security.get("dep", False)
                and security.get("aslr", False)
            ):
                vulnerabilities.append(
                    {
                        "name": "缺少控制流保护",
                        "severity": "中",
                        "description": "虽然启用了DEP和ASLR，但缺少控制流保护使得ROP攻击仍有可能",
                        "mitigation": "使用支持CFG的编译器选项重新编译",
                    }
                )

            # 检查加密信息
            crypto_info = await self._get_crypto_info(file_path)

            # 检查是否存在硬编码密钥
            if crypto_info.get("potential_keys", []):
                vulnerabilities.append(
                    {
                        "name": "潜在的硬编码密钥",
                        "severity": "高",
                        "description": "二进制文件中可能包含硬编码的密钥或秘密",
                        "mitigation": "避免在二进制文件中硬编码敏感信息，使用安全的密钥存储或密钥派生函数",
                        "evidence": crypto_info["potential_keys"][:5],  # 仅显示前5个证据
                    }
                )

            # 检查是否存在过期或弱加密算法
            weak_crypto = ["DES", "RC4", "MD5", "SHA1"]
            for const in crypto_info.get("crypto_constants", []):
                if any(weak in const for weak in weak_crypto):
                    vulnerabilities.append(
                        {
                            "name": "使用弱加密算法",
                            "severity": "中",
                            "description": f"检测到弱加密算法的使用: {const}",
                            "mitigation": "使用更强大的现代加密算法，如AES-256, SHA-256或更高",
                        }
                    )
                    break

            # 检查是否有签名
            signature = await self._get_signature(file_path)
            if not signature.get("is_signed", False):
                vulnerabilities.append(
                    {
                        "name": "未签名可执行文件",
                        "severity": "中",
                        "description": "可执行文件未经过代码签名，无法验证其完整性和来源",
                        "mitigation": "使用可信证书对可执行文件进行数字签名",
                    }
                )

            # 检查是否有版本信息
            version_info = await self._get_version_info(file_path)
            if not version_info:
                vulnerabilities.append(
                    {
                        "name": "缺少版本信息",
                        "severity": "低",
                        "description": "可执行文件缺少版本信息，难以追踪和管理",
                        "mitigation": "添加详细的版本资源信息",
                    }
                )

            # 检查高熵区段（可能是壳或混淆）
            for section in crypto_info.get("encrypted_sections", []):
                vulnerabilities.append(
                    {
                        "name": f"可能的加壳或混淆区段: {section['name']}",
                        "severity": "中",
                        "description": f"区段 {section['name']} 显示高熵值 ({section['entropy']}), 可能表示加壳、加密或混淆",
                        "mitigation": "如果不是预期的保护措施，调查可能的恶意行为",
                    }
                )

            return vulnerabilities

        except Exception as e:
            logger.error(f"扫描漏洞时出错: {e}")
            return []

    async def _perform_ai_analysis(
        self, file_path: str, analysis_result: Dict[str, Any]
    ) -> Dict[str, Any]:
        """使用AI服务增强PE分析

        Args:
            file_path: 文件路径
            analysis_result: 当前分析结果

        Returns:
            AI增强的分析结果
        """
        if not self.ai_service:
            logger.warning("AI服务不可用，跳过AI增强分析")
            return {"error": "AI服务不可用"}

        try:
            # 提取AI分析所需的关键信息
            pe_info = {
                "file_name": analysis_result["file_info"]["name"],
                "file_size": analysis_result["file_info"]["size"],
                "file_type": analysis_result["pe_header"]["machine_type"],
                "bitness": analysis_result["pe_header"].get("bitness", "未知"),
                "subsystem": analysis_result["pe_header"].get("subsystem_type", "未知"),
                "compilation_date": analysis_result["pe_header"].get("timestamp_readable", "未知"),
                "security_features": analysis_result["security_features"],
            }

            # 提取导入函数
            if "imports" in analysis_result:
                pe_info["imports"] = {}
                for dll, functions in analysis_result["imports"].items():
                    # 只提取前20个函数，避免提示词过长
                    pe_info["imports"][dll] = [f["name"] for f in functions[:20]]

            # 提取导出函数
            if "exports" in analysis_result:
                pe_info["exports"] = [f["name"] for f in analysis_result["exports"][:20]]

            # 提取区段信息
            if "sections" in analysis_result:
                pe_info["sections"] = [
                    {
                        "name": s["name"],
                        "size": s["raw_data_size"],
                        "flags": s["characteristics_flags"],
                        "entropy": s["entropy"],
                        "is_packed": s["is_packed"],
                    }
                    for s in analysis_result["sections"]
                ]

            # 提取版本信息
            if "version_info" in analysis_result:
                pe_info["version_info"] = analysis_result["version_info"]

            # 提取签名信息
            if "signature" in analysis_result:
                pe_info["signature"] = analysis_result["signature"]

            # 提取加密信息
            if "crypto_info" in analysis_result:
                pe_info["crypto_info"] = analysis_result["crypto_info"]

            # 提取资源信息
            if "resources" in analysis_result:
                resource_summary = {}
                for res_type, res_info in analysis_result["resources"].get("types", {}).items():
                    resource_summary[res_type] = res_info["count"]
                pe_info["resources"] = resource_summary

            # 提取字符串（限制数量，避免提示词过长）
            if "strings" in analysis_result:
                # 只选择可能有意义的字符串
                interesting_strings = []
                interesting_prefixes = [
                    "http",
                    "ftp",
                    "file",
                    "\\",
                    "dll",
                    "exe",
                    "version",
                    "CVE",
                    "password",
                    "key",
                ]

                for s in analysis_result["strings"][:200]:
                    # 只保留可能有意义的字符串
                    if any(s.startswith(prefix) for prefix in interesting_prefixes) or len(s) > 10:
                        interesting_strings.append(s)

                pe_info["strings"] = interesting_strings[:50]  # 限制数量

            # 提取漏洞信息
            if "vulnerabilities" in analysis_result:
                pe_info["vulnerabilities"] = analysis_result["vulnerabilities"]

            # 构建AI分析提示词
            prompt = f"""
            分析以下Windows PE可执行文件信息，并提供深入的安全评估和功能分析：

            文件信息:
            - 文件名: {pe_info["file_name"]}
            - 文件大小: {pe_info["file_size"]} 字节
            - 文件类型: {pe_info["file_type"]}
            - 位数: {pe_info["bitness"]}
            - 子系统: {pe_info["subsystem"]}
            - 编译日期: {pe_info["compilation_date"]}

            安全特性:
            {json.dumps(pe_info["security_features"], indent=2, ensure_ascii=False)}

            {"区段信息:" if "sections" in pe_info else ""}
            {json.dumps(pe_info.get("sections", []), indent=2, ensure_ascii=False) if "sections" in pe_info else ""}

            {"导入的DLL和函数:" if "imports" in pe_info else ""}
            {json.dumps(pe_info.get("imports", {}), indent=2, ensure_ascii=False) if "imports" in pe_info else ""}

            {"导出的函数:" if "exports" in pe_info else ""}
            {json.dumps(pe_info.get("exports", []), indent=2, ensure_ascii=False) if "exports" in pe_info else ""}

            {"版本信息:" if "version_info" in pe_info else ""}
            {json.dumps(pe_info.get("version_info", {}), indent=2, ensure_ascii=False) if "version_info" in pe_info else ""}

            {"签名信息:" if "signature" in pe_info else ""}
            {json.dumps(pe_info.get("signature", {}), indent=2, ensure_ascii=False) if "signature" in pe_info else ""}

            {"加密相关信息:" if "crypto_info" in pe_info else ""}
            {json.dumps(pe_info.get("crypto_info", {}), indent=2, ensure_ascii=False) if "crypto_info" in pe_info else ""}

            {"资源信息:" if "resources" in pe_info else ""}
            {json.dumps(pe_info.get("resources", {}), indent=2, ensure_ascii=False) if "resources" in pe_info else ""}

            {"关键字符串:" if "strings" in pe_info else ""}
            {json.dumps(pe_info.get("strings", []), indent=2, ensure_ascii=False) if "strings" in pe_info else ""}

            {"已识别的漏洞:" if "vulnerabilities" in pe_info else ""}
            {json.dumps(pe_info.get("vulnerabilities", []), indent=2, ensure_ascii=False) if "vulnerabilities" in pe_info else ""}

            请提供以下分析结果:
            1. 文件总体功能分析：这个可执行文件最可能的功能和用途是什么？
            2. 安全评估：基于文件结构和安全特性的整体安全性评估。
            3. 潜在风险：可能存在的漏洞和风险，以及可能的利用方式。
            4. 加固建议：如何增强这个可执行文件的安全性？
            5. 恶意行为评估：文件是否有任何恶意行为的迹象？如果有，请详细说明。

            以JSON格式返回，包含以下字段：file_purpose, security_assessment, potential_risks, hardening_recommendations, malware_assessment
            """

            # 调用AI服务进行分析
            ai_result = await self.ai_service.generate_analysis(prompt)

            # 处理AI结果
            try:
                # 尝试解析JSON结果
                if isinstance(ai_result, dict):
                    parsed_result = ai_result
                else:
                    # 从文本中提取JSON部分
                    json_pattern = r"```json\s*([\s\S]*?)\s*```"
                    match = re.search(json_pattern, ai_result)

                    if match:
                        json_str = match.group(1)
                        parsed_result = json.loads(json_str)
                    else:
                        # 如果没有JSON代码块，尝试直接解析整个字符串
                        parsed_result = json.loads(ai_result)

                # 确保结果包含所有预期的字段
                expected_fields = [
                    "file_purpose",
                    "security_assessment",
                    "potential_risks",
                    "hardening_recommendations",
                    "malware_assessment",
                ]

                for field in expected_fields:
                    if field not in parsed_result:
                        parsed_result[field] = "未提供分析"

                return parsed_result

            except Exception as e:
                logger.warning(f"解析AI分析结果时出错: {e}")

                # 返回原始文本作为结果
                return {
                    "raw_analysis": ai_result,
                    "parsing_error": str(e),
                    "note": "AI分析结果解析失败，返回原始文本",
                }

        except Exception as e:
            logger.error(f"执行AI增强分析时出错: {e}")
            return {"error": str(e)}

    def _get_timestamp(self) -> str:
        """获取当前时间戳

        Returns:
            时间戳字符串
        """
        import datetime

        return datetime.datetime.now().isoformat()

    def _get_cache_key(self, file_path: str, depth: str) -> str:
        """生成缓存键

        Args:
            file_path: 文件路径
            depth: 分析深度

        Returns:
            缓存键
        """
        # 计算文件哈希
        file_hash = hashlib.md5(usedforsecurity=False)
        with open(file_path, "rb") as f:
            file_hash.update(f.read())

        # 使用哈希值和深度作为键
        return f"{file_hash.hexdigest()}_{depth}"

    async def _get_from_cache(self, file_path: str, depth: str) -> Optional[Dict[str, Any]]:
        """从缓存获取分析结果

        Args:
            file_path: 文件路径
            depth: 分析深度

        Returns:
            缓存的分析结果，如果不存在则返回None
        """
        if not self.use_cache:
            return None

        # 生成缓存键
        cache_key = self._get_cache_key(file_path, depth)
        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        # 检查缓存是否存在
        if not os.path.exists(cache_file):
            return None

        # 读取缓存
        try:
            with open(cache_file, encoding="utf-8") as f:
                result = json.load(f)
            return result
        except Exception as e:
            logger.warning(f"读取缓存时出错: {e}")
            return None

    async def _save_to_cache(self, file_path: str, depth: str, result: Dict[str, Any]) -> bool:
        """保存分析结果到缓存

        Args:
            file_path: 文件路径
            depth: 分析深度
            result: 分析结果

        Returns:
            是否成功保存
        """
        if not self.use_cache:
            return False

        # 生成缓存键
        cache_key = self._get_cache_key(file_path, depth)
        cache_file = os.path.join(self.cache_dir, f"{cache_key}.json")

        # 保存缓存
        try:
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
            return True
        except Exception as e:
            logger.warning(f"保存缓存时出错: {e}")
            return False

    async def close(self) -> None:
        """关闭适配器并释放资源

        Returns:
            None
        """
        logger.info("关闭PE适配器")
        # 在这里执行任何需要的清理操作
