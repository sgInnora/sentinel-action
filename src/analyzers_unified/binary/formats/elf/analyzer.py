#!/usr/bin/env python3
"""
ELF 二进制格式分析器

此模块提供对 Linux ELF 格式二进制文件的分析功能，支持静态分析和插件扩展。
集成了底层分析引擎和高级安全分析功能。
"""

import glob
import importlib
import importlib.util
import json
import logging
import math
import os
import re
import subprocess
import tempfile
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ...core.binary_format_analyzer import (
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


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("binary_analysis.elf")

# ELF 相关常量
ELF_MAGIC = b"\x7fELF"


class ElfInfo(BinaryInfo):
    """ELF 特有信息类"""

    def __init__(self, file_path: str) -> None:
        """初始化 ELF 特有信息

        Args:
            file_path: ELF 文件路径
        """
        super().__init__(file_path, binary_type=BinaryType.ELF)
        self.elf_type = "UNKNOWN"  # EXEC, DYN, REL 等
        self.machine = "UNKNOWN"  # x86, ARM, MIPS 等
        self.os_abi = "UNKNOWN"  # SYSV, LINUX, FREEBSD 等
        self.has_interpreter = False
        self.interpreter = ""
        self.has_init_array = False
        self.has_fini_array = False
        self.has_dynamic = False
        self.has_note = False
        self.pie = False  # 是否是位置无关可执行文件
        self.stripped = False  # 是否被去除符号
        self.has_debug_info = False  # 是否包含调试信息

    def to_dict(self) -> Dict[str, Any]:
        """将 ELF 特有信息转换为字典

        Returns:
            包含 ELF 特有信息的字典
        """
        result = super().to_dict()
        result.update(
            {
                "elf_type": self.elf_type,
                "machine": self.machine,
                "os_abi": self.os_abi,
                "has_interpreter": self.has_interpreter,
                "interpreter": self.interpreter,
                "has_init_array": self.has_init_array,
                "has_fini_array": self.has_fini_array,
                "has_dynamic": self.has_dynamic,
                "has_note": self.has_note,
                "pie": self.pie,
                "stripped": self.stripped,
                "has_debug_info": self.has_debug_info,
            }
        )
        return result


class ELFAnalyzer:
    """ELF 文件分析器，支持插件系统"""

    def __init__(self) -> None:
        """初始化 ELF 分析器"""
        self.base_analyzer = ElfBaseAnalyzer()
        self.plugins = []
        self.load_plugins()

    def load_plugins(self) -> None:
        """加载所有 ELF 分析插件"""
        plugin_dir = os.path.join(os.path.dirname(__file__), "plugins")
        if not os.path.exists(plugin_dir):
            logger.warning(f"插件目录不存在: {plugin_dir}")
            return

        # 查找所有 Python 文件
        plugin_files = glob.glob(os.path.join(plugin_dir, "*.py"))
        for plugin_file in plugin_files:
            if plugin_file.endswith("__init__.py"):
                continue

            try:
                # 获取模块名
                module_name = os.path.basename(plugin_file)[:-3]  # 去掉 .py 后缀
                module_path = f"src.analyzers_unified.binary.formats.elf.plugins.{module_name}"

                # 导入模块
                spec = importlib.util.find_spec(module_path)
                if spec:
                    module = importlib.import_module(module_path)

                    # 查找模块中的 enhance_elf_analysis 函数
                    if hasattr(module, "enhance_elf_analysis"):
                        self.plugins.append(
                            {"name": module_name, "analyze": module.enhance_elf_analysis}
                        )
                        logger.info(f"加载 ELF 插件: {module_name}")
            except Exception as e:
                logger.error(f"加载插件 {plugin_file} 时出错: {e!s}")

        logger.info(f"已加载 {len(self.plugins)} 个 ELF 分析插件")

    def get_available_plugins(self) -> List[str]:
        """获取所有可用的插件名称

        Returns:
            插件名称列表
        """
        return [plugin["name"] for plugin in self.plugins]

    def can_analyze(self, file_path: str) -> bool:
        """检查当前分析器是否能分析给定的文件

        Args:
            file_path: 二进制文件路径

        Returns:
            如果是 ELF 文件则返回 True，否则返回 False
        """
        return self.base_analyzer.can_analyze(file_path)

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """分析 ELF 文件

        Args:
            file_path: ELF 文件路径
            options: 分析选项，支持以下选项：
                - plugins: 要使用的插件列表，不指定则使用所有插件
                - analysis_depth: 分析深度，可选值为 "basic", "standard", "deep"

        Returns:
            包含分析结果的字典
        """
        if not os.path.exists(file_path):
            return {"error": f"文件不存在: {file_path}"}

        if not self.can_analyze(file_path):
            return {"error": f"不是有效的 ELF 文件: {file_path}"}

        # 默认选项
        analysis_options = {"plugins": [], "analysis_depth": "standard"}  # 空列表表示使用所有插件

        # 更新选项
        if options:
            analysis_options.update(options)

        try:
            # 执行基本分析
            base_result = self.base_analyzer.analyze(file_path, analysis_options)

            # 转换为字典格式
            result = {
                "file_info": {
                    "filename": os.path.basename(file_path),
                    "file_size": os.path.getsize(file_path),
                    "file_type": "ELF",
                    "arch": base_result.binary_info.arch.name,
                    "bit_width": base_result.binary_info.bit_width,
                    "endian": base_result.binary_info.endian,
                    "elf_type": base_result.format_specific_info.get("elf_type", "未知"),
                    "machine": base_result.format_specific_info.get("machine", "未知"),
                    "interpreter": base_result.format_specific_info.get("interpreter", ""),
                    "pie": base_result.format_specific_info.get("pie", False),
                    "stripped": base_result.format_specific_info.get("stripped", False),
                    "has_debug_info": base_result.format_specific_info.get("has_debug_info", False),
                },
                "analysis_results": {},
                "sections": [
                    {
                        "name": section.name,
                        "address": hex(section.address),
                        "size": section.size,
                        "entropy": section.entropy,
                    }
                    for section in base_result.sections
                ],
                "imports": [
                    {"name": imp.name, "address": hex(imp.address) if imp.address else None}
                    for imp in base_result.imports
                ],
                "exports": [
                    {"name": exp.name, "address": hex(exp.address) if exp.address else None}
                    for exp in base_result.exports
                ],
                "symbols": [
                    {
                        "name": symbol.name,
                        "address": hex(symbol.address) if symbol.address else None,
                        "size": symbol.size,
                        "type": symbol.type,
                        "binding": symbol.binding,
                    }
                    for symbol in base_result.symbols
                ],
                "strings": [str(s.value) for s in base_result.strings],
            }

            # 确定要使用的插件
            selected_plugins = []
            if analysis_options["plugins"]:
                for plugin in self.plugins:
                    if plugin["name"] in analysis_options["plugins"]:
                        selected_plugins.append(plugin)
            else:
                selected_plugins = self.plugins

            # 应用所有插件
            for plugin in selected_plugins:
                try:
                    plugin_results = plugin["analyze"](file_path)
                    result["analysis_results"][plugin["name"]] = plugin_results
                except Exception as e:
                    logger.error(f"运行插件 {plugin['name']} 时出错: {e!s}")
                    result["analysis_results"][plugin["name"]] = {"error": str(e)}

            return result
        except Exception as e:
            logger.error(f"分析 ELF 文件时出错: {e!s}")
            import traceback

            logger.error(traceback.format_exc())
            return {"error": str(e)}


class ElfBaseAnalyzer(BinaryFormatAnalyzer):
    """ELF 格式底层分析器"""

    def __init__(self) -> None:
        """初始化 ELF 分析器"""
        self.readelf_path = self._find_readelf()
        self.objdump_path = self._find_objdump()

    def _find_readelf(self) -> str:
        """查找 readelf 工具的路径

        Returns:
            readelf 工具的路径，如果未找到则返回 'readelf'
        """
        # 常见的 readelf 路径
        common_paths = [
            "/usr/bin/readelf",
            "/usr/local/bin/readelf",
            "/opt/homebrew/bin/readelf",
            "/opt/homebrew/opt/binutils/bin/readelf",
        ]

        for path in common_paths:
            if os.path.exists(path):
                return path

        # 尝试使用 which 命令查找
        try:
            result = subprocess.run(
                ["which", "readelf"], capture_output=True, text=True, check=False
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except Exception:
            pass

        # 默认返回命令名，依赖 PATH
        return "readelf"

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

    def can_analyze(self, file_path: str) -> bool:
        """检查当前分析器是否能分析给定的文件

        Args:
            file_path: 二进制文件路径

        Returns:
            如果是 ELF 文件则返回 True，否则返回 False
        """
        if not os.path.exists(file_path) or os.path.isdir(file_path):
            return False

        try:
            with open(file_path, "rb") as f:
                magic = f.read(4)
                return magic == ELF_MAGIC
        except Exception as e:
            logger.error(f"检查文件 {file_path} 时出错: {e!s}")
            return False

    def get_binary_info(self, file_path: str) -> ElfInfo:
        """获取 ELF 文件的基本信息

        Args:
            file_path: ELF 文件路径

        Returns:
            ELF 文件的基本信息
        """
        elf_info = ElfInfo(file_path)

        try:
            # 运行 readelf -h 获取 ELF 头信息
            result = subprocess.run(
                [self.readelf_path, "-h", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode != 0:
                logger.error(f"运行 readelf 命令出错: {result.stderr}")
                return elf_info

            output = result.stdout

            # 解析架构
            if "Class:" in output:
                bit_width_match = re.search(r"Class:\s+ELF(\d+)", output)
                if bit_width_match:
                    elf_info.bit_width = int(bit_width_match.group(1))

            # 解析字节序
            if "Data:" in output:
                endian_match = re.search(r"Data:\s+.*([Ll]ittle|[Bb]ig)", output)
                if endian_match:
                    elf_info.endian = endian_match.group(1).lower()

            # 解析 ELF 类型
            if "Type:" in output:
                type_match = re.search(r"Type:\s+([A-Z]+)", output)
                if type_match:
                    elf_info.elf_type = type_match.group(1)

            # 解析机器类型
            if "Machine:" in output:
                machine_match = re.search(r"Machine:\s+(.+)$", output, re.MULTILINE)
                if machine_match:
                    machine = machine_match.group(1).strip()
                    elf_info.machine = machine

                    # 设置架构
                    if "X86-64" in machine:
                        elf_info.arch = BinaryArch.X86_64
                    elif "Intel 80386" in machine:
                        elf_info.arch = BinaryArch.X86
                    elif "ARM aarch64" in machine:
                        elf_info.arch = BinaryArch.ARM64
                    elif "ARM" in machine:
                        elf_info.arch = BinaryArch.ARM
                    elif "MIPS64" in machine:
                        elf_info.arch = BinaryArch.MIPS64
                    elif "MIPS" in machine:
                        elf_info.arch = BinaryArch.MIPS
                    elif "RISC-V" in machine and elf_info.bit_width == 64:
                        elf_info.arch = BinaryArch.RISCV64
                    elif "RISC-V" in machine:
                        elf_info.arch = BinaryArch.RISCV

            # 解析入口点
            if "Entry point address:" in output:
                entry_match = re.search(r"Entry point address:\s+0x([0-9a-fA-F]+)", output)
                if entry_match:
                    elf_info.entry_point = int(entry_match.group(1), 16)

            # 检查是否包含解释器
            interp_cmd = subprocess.run(
                [self.readelf_path, "-l", file_path], capture_output=True, text=True, check=False
            )
            if (
                interp_cmd.returncode == 0
                and "[Requesting program interpreter:" in interp_cmd.stdout
            ):
                elf_info.has_interpreter = True
                interp_match = re.search(
                    r"\[Requesting program interpreter: ([^\]]+)\]", interp_cmd.stdout
                )
                if interp_match:
                    elf_info.interpreter = interp_match.group(1)

            # 检查段表
            section_cmd = subprocess.run(
                [self.readelf_path, "-S", file_path], capture_output=True, text=True, check=False
            )
            if section_cmd.returncode == 0:
                section_output = section_cmd.stdout

                # 检查 .init_array 和 .fini_array 段
                elf_info.has_init_array = ".init_array" in section_output
                elf_info.has_fini_array = ".fini_array" in section_output

                # 检查 .dynamic 段
                elf_info.has_dynamic = ".dynamic" in section_output

                # 检查 .note 段
                elf_info.has_note = ".note" in section_output

                # 检查调试信息段
                elf_info.has_debug_info = ".debug_info" in section_output

            # 检查是否是位置无关可执行文件
            if elf_info.elf_type == "DYN" and elf_info.has_interpreter:
                elf_info.pie = True

            # 检查是否被去除符号
            symbol_cmd = subprocess.run(
                [self.readelf_path, "-s", file_path], capture_output=True, text=True, check=False
            )
            if symbol_cmd.returncode == 0:
                # 如果符号表内容少，可能表示已被去除符号
                elf_info.stripped = "Symbol table '.symtab' contains" not in symbol_cmd.stdout

        except Exception as e:
            logger.error(f"获取 ELF 信息时出错: {e!s}")
            import traceback

            logger.debug(traceback.format_exc())

        return elf_info

    def analyze(
        self, file_path: str, analysis_options: Dict[str, Any] = None
    ) -> BinaryAnalysisResult:
        """分析 ELF 文件

        Args:
            file_path: ELF 文件路径
            analysis_options: 分析选项，支持以下选项：
                - analyze_sections: 是否分析段 (默认 True)
                - analyze_symbols: 是否分析符号 (默认 True)
                - analyze_imports: 是否分析导入 (默认 True)
                - analyze_exports: 是否分析导出 (默认 True)
                - extract_strings: 是否提取字符串 (默认 True)
                - check_security: 是否检查安全特性 (默认 True)

        Returns:
            ELF 分析结果
        """
        # 默认选项
        options = {
            "analyze_sections": True,
            "analyze_symbols": True,
            "analyze_imports": True,
            "analyze_exports": True,
            "extract_strings": True,
            "check_security": True,
        }

        # 更新选项
        if analysis_options:
            options.update(analysis_options)

        # 获取基本信息
        elf_info = self.get_binary_info(file_path)
        result = BinaryAnalysisResult(elf_info)

        # 填充 ELF 特有信息
        result.format_specific_info = {
            "elf_type": elf_info.elf_type,
            "machine": elf_info.machine,
            "os_abi": elf_info.os_abi,
            "interpreter": elf_info.interpreter,
            "pie": elf_info.pie,
            "stripped": elf_info.stripped,
            "has_debug_info": elf_info.has_debug_info,
        }

        # 分析段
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

        # 提取字符串
        if options["extract_strings"]:
            result.strings = self.extract_strings(file_path)

        # 检查安全特性
        if options["check_security"]:
            result.security_features = self.check_security_features(file_path)

        return result

    def extract_sections(self, file_path: str) -> List[BinarySection]:
        """提取二进制文件的段信息

        Args:
            file_path: 二进制文件路径

        Returns:
            段信息列表
        """
        sections = []

        try:
            # 运行 readelf -S 获取段信息
            cmd_result = subprocess.run(
                [self.readelf_path, "-S", file_path], capture_output=True, text=True, check=False
            )

            if cmd_result.returncode != 0:
                logger.error(f"运行 readelf -S 命令出错: {cmd_result.stderr}")
                return sections

            output = cmd_result.stdout

            # 使用正则表达式解析段信息
            section_pattern = re.compile(
                r"\[\s*(\d+)\]\s+(\S+)\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)"
            )

            for match in section_pattern.finditer(output):
                section_idx = int(match.group(1))
                section_name = match.group(2)
                section_type = match.group(3)
                section_addr = int(match.group(4), 16)
                section_offset = int(match.group(5), 16)
                section_size = int(match.group(6), 16)

                # 只有真实的段才添加
                if section_name != "" and section_name != "NULL":
                    # 计算段熵值
                    entropy = self._calculate_section_entropy(
                        file_path, section_offset, section_size
                    )

                    # 获取段权限 (从readelf输出中提取 "AX" 等标记)
                    perm_match = re.search(
                        r"\[\s*" + str(section_idx) + r"\].*\s([WAXMSILGxp]+)\s", output
                    )
                    permissions = perm_match.group(1) if perm_match else ""

                    section = BinarySection(
                        name=section_name,
                        address=section_addr,
                        size=section_size,
                        offset=section_offset,
                        permissions=permissions,
                    )
                    section.entropy = entropy
                    sections.append(section)

        except Exception as e:
            logger.error(f"分析段时出错: {e!s}")

        return sections

    def _calculate_section_entropy(self, file_path: str, offset: int, size: int) -> float:
        """计算文件段的熵值

        Args:
            file_path: 文件路径
            offset: 段的文件偏移量
            size: 段的大小

        Returns:
            熵值，范围 0-8
        """
        if size == 0:
            return 0.0

        try:
            with open(file_path, "rb") as f:
                f.seek(offset)
                data = f.read(size)

            if not data:
                return 0.0

            # 计算熵值
            byte_counts = defaultdict(int)
            for byte in data:
                byte_counts[byte] += 1

            entropy = 0.0
            for count in byte_counts.values():
                probability = count / size
                entropy -= probability * math.log2(probability)

            return entropy

        except Exception as e:
            logger.error(f"计算段熵值时出错: {e!s}")
            return 0.0

    def extract_symbols(self, file_path: str) -> List[BinarySymbol]:
        """提取二进制文件的符号信息

        Args:
            file_path: 二进制文件路径

        Returns:
            符号信息列表
        """
        symbols = []

        try:
            # 运行 readelf -s 获取符号信息
            cmd_result = subprocess.run(
                [self.readelf_path, "-s", file_path], capture_output=True, text=True, check=False
            )

            if cmd_result.returncode != 0:
                logger.error(f"运行 readelf -s 命令出错: {cmd_result.stderr}")
                return symbols

            output = cmd_result.stdout

            # 使用正则表达式解析符号信息
            symbol_pattern = re.compile(
                r"\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(\S+)$",
                re.MULTILINE,
            )

            for match in symbol_pattern.finditer(output):
                try:
                    addr = int(match.group(1), 16)
                    size = int(match.group(2))
                    type_str = match.group(3)
                    bind_str = match.group(4)
                    visibility = match.group(5)
                    ndx = match.group(6)
                    name = match.group(7)

                    # 过滤无用符号
                    if name == "" or name == "$" or ndx == "UND" and addr == 0:
                        continue

                    # 创建符号对象
                    symbol = BinarySymbol(
                        name=name,
                        address=addr,
                        size=size,
                        type=type_str,
                        binding=bind_str,
                        section=ndx,
                    )
                    symbols.append(symbol)
                except Exception as e:
                    logger.error(f"解析符号时出错: {e!s}")
                    continue

        except Exception as e:
            logger.error(f"分析符号时出错: {e!s}")

        return symbols

    def extract_imports(self, file_path: str) -> List[BinaryImport]:
        """提取二进制文件的导入符号

        Args:
            file_path: 二进制文件路径

        Returns:
            导入符号列表
        """
        imports = []

        try:
            # 运行 readelf -d 获取动态节信息
            cmd_result = subprocess.run(
                [self.readelf_path, "-d", file_path], capture_output=True, text=True, check=False
            )

            if cmd_result.returncode != 0:
                logger.error(f"运行 readelf -d 命令出错: {cmd_result.stderr}")
                return imports

            # 运行 readelf -r 获取重定位信息
            rel_result = subprocess.run(
                [self.readelf_path, "-r", file_path], capture_output=True, text=True, check=False
            )

            if rel_result.returncode != 0:
                logger.error(f"运行 readelf -r 命令出错: {rel_result.stderr}")
                return imports

            # 解析重定位条目，从中提取导入符号
            reloc_output = rel_result.stdout

            import_pattern = re.compile(
                r"([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+\w+\s+[0-9a-fA-F]+\s+(\S+)(@.*)?$", re.MULTILINE
            )

            seen_names = set()  # 用于去重

            for match in import_pattern.finditer(reloc_output):
                addr = int(match.group(1), 16)
                name = match.group(2)

                # 处理带版本信息的符号
                version_suffix = match.group(3) if match.group(3) else ""
                full_name = name + version_suffix

                # 去重
                if full_name in seen_names:
                    continue

                seen_names.add(full_name)

                # 创建导入对象
                imp = BinaryImport(
                    name=full_name,
                    library="",
                    address=addr,  # ELF 没有具体库信息，用空字符串表示
                )
                imports.append(imp)

        except Exception as e:
            logger.error(f"分析导入符号时出错: {e!s}")

        return imports

    def extract_exports(self, file_path: str) -> List[BinaryExport]:
        """提取二进制文件的导出符号

        Args:
            file_path: 二进制文件路径

        Returns:
            导出符号列表
        """
        exports = []

        try:
            # 运行 readelf -s 获取符号信息
            cmd_result = subprocess.run(
                [self.readelf_path, "-s", file_path], capture_output=True, text=True, check=False
            )

            if cmd_result.returncode != 0:
                logger.error(f"运行 readelf -s 命令出错: {cmd_result.stderr}")
                return exports

            output = cmd_result.stdout

            # 使用正则表达式解析符号信息
            symbol_pattern = re.compile(
                r"\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(\S+)$",
                re.MULTILINE,
            )

            seen_names = set()  # 用于去重

            for match in symbol_pattern.finditer(output):
                try:
                    addr = int(match.group(1), 16)
                    size = int(match.group(2))
                    type_str = match.group(3)
                    bind_str = match.group(4)
                    visibility = match.group(5)
                    ndx = match.group(6)
                    name = match.group(7)

                    # 只考虑全局/弱绑定的函数和对象，它们通常是导出符号
                    if (
                        (bind_str == "GLOBAL" or bind_str == "WEAK")
                        and (type_str == "FUNC" or type_str == "OBJECT")
                        and ndx != "UND"
                        and name
                        and addr > 0
                    ):
                        # 去重
                        if name in seen_names:
                            continue

                        seen_names.add(name)

                        # 创建导出对象
                        exp = BinaryExport(name=name, address=addr, ordinal=0)  # ELF没有序号概念
                        exports.append(exp)

                except Exception as e:
                    logger.error(f"解析导出符号时出错: {e!s}")
                    continue

        except Exception as e:
            logger.error(f"分析导出符号时出错: {e!s}")

        return exports

    def extract_strings(self, file_path: str) -> List[BinaryString]:
        """从二进制文件中提取字符串

        Args:
            file_path: 二进制文件路径

        Returns:
            字符串列表
        """
        strings = []

        try:
            # 使用 strings 命令提取字符串
            strings_cmd = subprocess.run(
                ["strings", "-a", file_path], capture_output=True, text=True, check=False
            )

            if strings_cmd.returncode != 0:
                logger.error(f"运行 strings 命令出错: {strings_cmd.stderr}")
                return strings

            strings_output = strings_cmd.stdout.splitlines()

            # 过滤掉太短或太长的字符串
            for s in strings_output:
                if len(s) >= 4 and len(s) <= 10000:
                    string = BinaryString(
                        value=s,
                        address=0,
                        encoding="ascii",  # 我们不知道字符串的地址
                    )
                    strings.append(string)

        except Exception as e:
            logger.error(f"提取字符串时出错: {e!s}")

        return strings

    def check_security_features(self, file_path: str) -> Dict[str, Any]:
        """检查二进制文件的安全特性

        Args:
            file_path: 二进制文件路径

        Returns:
            安全特性字典
        """
        security_features = {}

        try:
            # 1. 检查 NX (No-Execute)
            nx_enabled = False

            # 运行 readelf -l 获取程序头信息
            phdr_cmd = subprocess.run(
                [self.readelf_path, "-l", file_path], capture_output=True, text=True, check=False
            )

            if phdr_cmd.returncode == 0 and "GNU_STACK" in phdr_cmd.stdout:
                stack_flags_match = re.search(
                    r"GNU_STACK\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(.W.)$",
                    phdr_cmd.stdout,
                    re.MULTILINE,
                )
                if stack_flags_match:
                    stack_flags = stack_flags_match.group(1)
                    # 如果标志中不含 E (可执行)，则 NX 已启用
                    nx_enabled = "E" not in stack_flags

            security_features["nx"] = nx_enabled

            # 2. 检查 PIE (Position Independent Executable)
            pie_enabled = False

            # 运行 readelf -h 获取文件头信息
            header_cmd = subprocess.run(
                [self.readelf_path, "-h", file_path], capture_output=True, text=True, check=False
            )

            if header_cmd.returncode == 0:
                # 检查类型是否为 DYN (动态可执行文件)
                if "Type: DYN" in header_cmd.stdout and "program interpreter" in phdr_cmd.stdout:
                    pie_enabled = True

            security_features["pie"] = pie_enabled

            # 3. 检查符号表是否存在（是否stripped）
            stripped = False

            symbol_cmd = subprocess.run(
                [self.readelf_path, "-s", file_path], capture_output=True, text=True, check=False
            )

            if symbol_cmd.returncode == 0:
                # 如果符号表内容少，可能表示已被去除符号
                stripped = "Symbol table '.symtab' contains" not in symbol_cmd.stdout

            security_features["stripped"] = stripped

            # 4. 检查 RELRO (RELocation Read-Only)
            relro = "No RELRO"

            relro_cmd = subprocess.run(
                [self.readelf_path, "-l", "-d", file_path],
                capture_output=True,
                text=True,
                check=False,
            )

            if relro_cmd.returncode == 0:
                # 检查完全 RELRO
                if "BIND_NOW" in relro_cmd.stdout:
                    relro = "Full RELRO"
                # 检查部分 RELRO
                elif "GNU_RELRO" in relro_cmd.stdout:
                    relro = "Partial RELRO"

            security_features["relro"] = relro

            # 5. 检查 Stack Canary
            canary_enabled = False

            if symbol_cmd.returncode == 0:
                # 检查是否存在 __stack_chk_fail 符号，这表明启用了 stack canary
                canary_enabled = "__stack_chk_fail" in symbol_cmd.stdout

            security_features["stack_canary"] = canary_enabled

            # 6. 检查 FORTIFY_SOURCE
            fortify_enabled = False

            if symbol_cmd.returncode == 0:
                # 检查是否存在 __*_chk 函数，这表明启用了 FORTIFY_SOURCE
                fortify_enabled = "__" in symbol_cmd.stdout and "_chk" in symbol_cmd.stdout

            security_features["fortify_source"] = fortify_enabled

        except Exception as e:
            logger.error(f"检查安全特性时出错: {e!s}")

        return security_features
