#!/usr/bin/env python3
"""
ELF文件适配器模块

此模块提供了ELF二进制文件格式的分析适配器。
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import tempfile
import traceback
from typing import Any, Dict, List, Optional, Set, Tuple

from src.core.adapters.base_adapter import AdapterCapability, BaseAnalysisResult
from src.core.adapters.specialized_adapters import BinaryFormatAdapter


logger = logging.getLogger(__name__)


class ELFAdapter(BinaryFormatAdapter):
    """ELF文件格式适配器，用于分析ELF二进制文件"""

    def get_capabilities(self) -> Set[AdapterCapability]:
        """获取适配器支持的能力

        Returns:
            适配器能力集合
        """
        return {
            AdapterCapability.STATIC_ANALYSIS,
            AdapterCapability.BINARY_ANALYSIS,
            AdapterCapability.DISASSEMBLY,
            AdapterCapability.SECURITY_ANALYSIS,
            AdapterCapability.FUNCTION_ANALYSIS,
            AdapterCapability.VULNERABILITY_DETECTION,
        }

    def __init__(self, **kwargs: Any) -> None:
        """初始化ELF适配器

        Args:
            **kwargs: 额外参数
        """
        super().__init__("elf")
        self.analysis_depth = kwargs.get("analysis_depth", "standard")
        self.use_cache = kwargs.get("use_cache", True)
        self.cache_dir = kwargs.get("cache_dir", "analysis_cache")
        self.dependencies_checked = False

        # 可选的AI服务
        self.ai_service = kwargs.get("ai_service")

        # ELF分析器实例
        self.elf_analyzer = None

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
            logger.error("初始化ELF适配器失败：缺少必要工具")
            return False

        # 初始化ELF分析器
        try:
            from src.analyzers_unified.analyzers.elf_analyzer import ELFAnalyzer

            self.elf_analyzer = ELFAnalyzer()
            logger.info("成功初始化ELF分析器")
        except ImportError:
            logger.warning("未能初始化ELF分析器，将使用基本分析功能")
            self.elf_analyzer = None

        logger.info("ELF适配器初始化完成")
        return True

    async def _check_dependencies(self) -> bool:
        """检查依赖工具

        Returns:
            是否所有依赖工具都可用
        """
        if self.dependencies_checked:
            return True

        # 检查必要的工具
        tools = ["readelf", "objdump", "file"]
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

        self.dependencies_checked = True
        return True

    def can_analyze(self, file_path: str) -> bool:
        """检查是否能分析给定文件

        Args:
            file_path: 文件路径

        Returns:
            是否可以分析
        """
        # 使用detect_file_type替代os.popen("file")
        try:
            from src.utils.binary_strings import detect_file_type

            result = detect_file_type(file_path)
            return "ELF" in result
        except Exception as e:
            logger.error(f"检查文件类型时出错: {e}")
            return False

    async def analyze(
        self, file_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """分析ELF文件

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

        # 检查是否为ELF文件
        if not self.can_analyze(file_path):
            logger.error(f"不是ELF文件: {file_path}")
            return {"error": f"不是ELF文件: {file_path}"}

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

            # 如果ELF分析器可用，尝试使用它进行分析
            if self.elf_analyzer:
                try:
                    # 准备分析选项
                    analyzer_options = {
                        "extract_strings": depth in ["standard", "deep"],
                        "check_packing": True,
                        "check_security": True,
                        "extract_symbols": True,
                        "extract_dependencies": True,
                        "check_vulnerabilities": depth == "deep",
                    }

                    # 调用ELF分析器
                    analysis_result = self.elf_analyzer.analyze(file_path, analyzer_options)

                    # 处理分析结果
                    if analysis_result and analysis_result.status == "success":
                        # 转换分析器结果
                        metadata = analysis_result.metadata

                        # 构建基本结果
                        result = {
                            "file_type": "ELF",
                            "analyzer": "ELFAdapter+ELFAnalyzer",
                            "analysis_time": self._get_timestamp(),
                            "file_info": file_info,
                            "elf_header": metadata.get("elf_header", {}),
                            "security_features": metadata.get("security_features", {}),
                        }

                        # 根据分析深度添加额外信息
                        if depth in ("standard", "deep"):
                            result["sections"] = metadata.get("section_headers", [])
                            result["program_headers"] = metadata.get("program_headers", [])
                            result["symbols"] = metadata.get("symbols", [])[:100]  # 限制数量
                            result["imports"] = metadata.get("imports", [])
                            result["dynamics"] = {
                                "entries": metadata.get("dynamic_entries", []),
                                "shared_libraries": metadata.get("dependencies", []),
                            }

                            # 提取字符串
                            if "strings" in metadata:
                                result["strings"] = metadata["strings"][:200]  # 限制数量
                            else:
                                result["strings"] = await self._get_strings(file_path)[
                                    :200
                                ]  # 限制数量

                        # 深度分析
                        if depth == "deep":
                            # 是否存在混淆或加壳
                            if "packing_info" in metadata:
                                result["packing_info"] = metadata["packing_info"]

                            # 提取更多符号
                            if "symbols" in metadata:
                                result["symbols"] = metadata["symbols"]  # 不限制数量

                            # 漏洞信息
                            if "vulnerabilities" in metadata:
                                result["vulnerabilities"] = metadata["vulnerabilities"]
                            else:
                                # 使用适配器的扫描功能
                                result["vulnerabilities"] = await self._scan_vulnerabilities(
                                    file_path
                                )

                            # AI增强分析（如果启用且AI服务可用）
                            if options.get("ai_enhanced", False) and self.ai_service:
                                ai_analysis = await self._perform_ai_analysis(file_path, result)
                                result["ai_analysis"] = ai_analysis

                        # 保存到缓存
                        if self.use_cache:
                            await self._save_to_cache(file_path, depth, result)

                        return result

                except Exception as e:
                    logger.error(f"使用ELF分析器分析失败，退回到基础分析: {e}")
                    logger.debug(traceback.format_exc())
                    # 如果ELF分析器失败，回退到基础分析

            # 基础分析流程（当ELF分析器不可用或分析失败时）
            logger.info("使用基础分析流程")

            # ELF头信息
            elf_header = await self._get_elf_header(file_path)

            # 段信息
            sections = await self._get_sections(file_path)

            # 程序头信息
            program_headers = await self._get_program_headers(file_path)

            # 符号表
            symbols = await self._get_symbols(file_path)

            # 动态链接信息
            dynamics = await self._get_dynamics(file_path)

            # 编译信息
            build_info = await self._get_build_info(file_path)

            # 安全特性
            security_features = await self._get_security_features(file_path)

            # 基本结果
            result = {
                "file_type": "ELF",
                "analyzer": "ELFAdapter",
                "analysis_time": self._get_timestamp(),
                "file_info": file_info,
                "elf_header": elf_header,
                "security_features": security_features,
                "build_info": build_info,
                "dynamics": dynamics,
            }

            # 根据分析深度添加额外信息
            if depth in ("standard", "deep"):
                result["sections"] = sections
                result["program_headers"] = program_headers
                result["symbols"] = symbols[:100]  # 限制数量，避免结果过大

                # 提取导入函数
                result["imports"] = await self._get_imports(file_path)

                # 提取字符串
                result["strings"] = await self._get_strings(file_path)[:200]  # 限制数量

            # 深度分析
            if depth == "deep":
                # 反汇编主要函数
                result["disassembly"] = await self._get_disassembly(
                    file_path, options.get("max_functions", 10)
                )

                # 提取更多符号
                result["symbols"] = symbols  # 不限制数量

                # 控制流分析（如果可用）
                if options.get("control_flow", False):
                    result["control_flow"] = await self._get_control_flow(file_path)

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
            logger.error(f"分析ELF文件时出错: {file_path} - {e}")
            import traceback

            logger.debug(traceback.format_exc())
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

    async def _get_elf_header(self, file_path: str) -> Dict[str, Any]:
        """获取ELF头信息

        Args:
            file_path: 文件路径

        Returns:
            ELF头信息
        """
        process = await asyncio.create_subprocess_exec(
            "readelf",
            "-h",
            file_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()

        if process.returncode != 0:
            logger.error(f"获取ELF头信息失败: {stderr.decode()}")
            return {}

        output = stdout.decode()

        # 解析输出
        result = {}
        for line in output.splitlines():
            line = line.strip()
            if ":" in line:
                key, value = [x.strip() for x in line.split(":", 1)]
                result[key] = value

        # 提取架构信息
        if "Machine" in result:
            architecture = result["Machine"]
        else:
            architecture = "未知"

        # 提取位数
        if "Class" in result:
            if "ELF64" in result["Class"]:
                bits = 64
            elif "ELF32" in result["Class"]:
                bits = 32
            else:
                bits = 0
        else:
            bits = 0

        # 提取入口点
        if "Entry point address" in result:
            entry_point = result["Entry point address"]
        else:
            entry_point = "0x0"

        # 整理结果
        return {
            "architecture": architecture,
            "bits": bits,
            "entry_point": entry_point,
            "class": result.get("Class", ""),
            "data": result.get("Data", ""),
            "os_abi": result.get("OS/ABI", ""),
            "type": result.get("Type", ""),
            "raw_header": result,
        }

    async def _get_sections(self, file_path: str) -> List[Dict[str, Any]]:
        """获取段信息

        Args:
            file_path: 文件路径

        Returns:
            段信息列表
        """
        process = await asyncio.create_subprocess_exec(
            "readelf",
            "-S",
            file_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()

        if process.returncode != 0:
            logger.error(f"获取段信息失败: {stderr.decode()}")
            return []

        output = stdout.decode()

        # 解析输出
        sections = []
        section_lines = []
        section_headers = []
        reading_headers = False
        reading_sections = False

        for line in output.splitlines():
            line = line.strip()

            # 识别表头
            if "Section Headers:" in line:
                reading_headers = True
                continue

            # 识别列名行
            if reading_headers and "[" in line and "Name" in line and "Type" in line:
                # 找到列名
                headers_line = line
                for next_line in output.splitlines():
                    next_line = next_line.strip()
                    if next_line and "[" not in next_line and "Name" not in next_line:
                        if len(next_line) >= len(headers_line):
                            headers_line += " " + next_line
                        break

                # 解析列名位置
                headers = []
                pos = 0
                while pos < len(headers_line):
                    for header in [
                        "Nr",
                        "Name",
                        "Type",
                        "Address",
                        "Offset",
                        "Size",
                        "ES",
                        "Flg",
                        "Lk",
                        "Inf",
                        "Al",
                    ]:
                        if header in headers_line[pos:]:
                            header_pos = headers_line.find(header, pos)
                            if header_pos >= pos:
                                headers.append((header, header_pos))
                                pos = header_pos + len(header)
                                break
                    else:
                        break

                section_headers = [(h[0], h[1]) for h in headers]
                reading_headers = False
                reading_sections = True
                continue

            # 读取段信息
            if reading_sections and line and "[" in line:
                section_lines.append(line)

        # 解析段信息
        for line in section_lines:
            section = {}
            for i in range(len(section_headers) - 1):
                header, start = section_headers[i]
                next_header, next_start = section_headers[i + 1]

                # 提取字段值
                value = line[start:next_start].strip()
                section[header] = value

            # 处理最后一个字段
            if section_headers:
                last_header, last_start = section_headers[-1]
                section[last_header] = line[last_start:].strip()

            # 添加到结果
            if section:
                sections.append(section)

        return sections

    async def _get_program_headers(self, file_path: str) -> List[Dict[str, Any]]:
        """获取程序头信息

        Args:
            file_path: 文件路径

        Returns:
            程序头信息列表
        """
        process = await asyncio.create_subprocess_exec(
            "readelf",
            "-l",
            file_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()

        if process.returncode != 0:
            logger.error(f"获取程序头信息失败: {stderr.decode()}")
            return []

        output = stdout.decode()

        # 解析输出
        headers = []
        current_header = None
        reading_headers = False

        for line in output.splitlines():
            line = line.strip()

            # 识别程序头部表
            if "Program Headers:" in line:
                reading_headers = True
                continue

            if reading_headers:
                if not line:
                    continue

                # 遇到新段落，结束程序头解析
                if "Section to Segment mapping:" in line:
                    reading_headers = False
                    continue

                # 新的程序头
                if "Type" in line and "Offset" in line:
                    continue

                # 解析行
                parts = line.split()
                if len(parts) >= 7:
                    header = {
                        "Type": parts[0],
                        "Offset": parts[1],
                        "VirtAddr": parts[2],
                        "PhysAddr": parts[3],
                        "FileSiz": parts[4],
                        "MemSiz": parts[5],
                        "Flags": parts[6],
                    }

                    if len(parts) > 7:
                        header["Align"] = parts[7]

                    headers.append(header)

        return headers

    async def _get_symbols(self, file_path: str) -> List[Dict[str, str]]:
        """获取符号表

        Args:
            file_path: 文件路径

        Returns:
            符号表列表
        """
        process = await asyncio.create_subprocess_exec(
            "readelf",
            "-s",
            file_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()

        if process.returncode != 0:
            logger.error(f"获取符号表失败: {stderr.decode()}")
            return []

        output = stdout.decode()

        # 解析输出
        symbols = []
        reading_symbols = False

        for line in output.splitlines():
            line = line.strip()

            # 识别符号表
            if "Symbol table" in line and "contains" in line:
                reading_symbols = True
                continue

            if reading_symbols:
                if not line or "Num:" in line:
                    continue

                # 解析行
                parts = line.split()
                if len(parts) >= 8:
                    symbol = {
                        "Num": parts[0],
                        "Value": parts[1],
                        "Size": parts[2],
                        "Type": parts[3],
                        "Bind": parts[4],
                        "Vis": parts[5],
                        "Ndx": parts[6],
                        "Name": parts[7],
                    }
                    symbols.append(symbol)

                # 遇到新的符号表，重置
                if "Symbol table" in line and "contains" in line:
                    continue

        return symbols

    async def _get_dynamics(self, file_path: str) -> Dict[str, Any]:
        """获取动态链接信息

        Args:
            file_path: 文件路径

        Returns:
            动态链接信息
        """
        process = await asyncio.create_subprocess_exec(
            "readelf",
            "-d",
            file_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()

        if process.returncode != 0:
            logger.error(f"获取动态链接信息失败: {stderr.decode()}")
            return {}

        output = stdout.decode()

        # 解析输出
        dynamic_entries = []
        shared_libraries = []
        reading_dynamics = False

        for line in output.splitlines():
            line = line.strip()

            # 识别动态段
            if "Dynamic section at offset" in line:
                reading_dynamics = True
                continue

            if reading_dynamics:
                if not line or "Tag" in line:
                    continue

                # 解析行
                parts = line.split(":", 1)
                if len(parts) == 2:
                    tag = parts[0].strip()
                    value = parts[1].strip()

                    # 记录条目
                    dynamic_entries.append({"tag": tag, "value": value})

                    # 检查共享库
                    if "(NEEDED)" in tag:
                        lib_name = value.split("[")[0].strip()
                        shared_libraries.append(lib_name)

        return {"entries": dynamic_entries, "shared_libraries": shared_libraries}

    async def _get_build_info(self, file_path: str) -> Dict[str, str]:
        """获取编译信息

        Args:
            file_path: 文件路径

        Returns:
            编译信息
        """
        # 使用strings和grep查找编译信息
        compiler_info = {}

        try:
            # 获取编译器版本
            process = await asyncio.create_subprocess_exec(
                "strings", file_path, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()

            output = stdout.decode()

            # 寻找GCC版本信息
            for line in output.splitlines():
                if "GCC:" in line or "gcc" in line.lower() and "version" in line.lower():
                    compiler_info["compiler"] = line.strip()
                    break

            # 寻找编译时间
            for line in output.splitlines():
                months = [
                    "Jan",
                    "Feb",
                    "Mar",
                    "Apr",
                    "May",
                    "Jun",
                    "Jul",
                    "Aug",
                    "Sep",
                    "Oct",
                    "Nov",
                    "Dec",
                ]
                if any(month in line for month in months) and ":" in line and len(line) < 50:
                    try:
                        # 简单验证是否像日期格式
                        for month in months:
                            if month in line and any(c.isdigit() for c in line):
                                compiler_info["build_date"] = line.strip()
                                break
                    except Exception:
                        pass
        except Exception as e:
            logger.warning(f"获取编译信息时出错: {e}")

        return compiler_info

    async def _get_security_features(self, file_path: str) -> Dict[str, bool]:
        """获取安全特性

        Args:
            file_path: 文件路径

        Returns:
            安全特性字典
        """
        security = {
            "nx": False,
            "canary": False,
            "pie": False,
            "relro": "No",
            "rpath": False,
            "runpath": False,
            "symbols": True,
        }

        try:
            # 检查NX (DEP)
            process = await asyncio.create_subprocess_exec(
                "readelf",
                "-l",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if "GNU_STACK" in stdout.decode() and "RWE" not in stdout.decode():
                security["nx"] = True

            # 检查栈保护（canary）
            process = await asyncio.create_subprocess_exec(
                "readelf",
                "-s",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if "__stack_chk_fail" in stdout.decode():
                security["canary"] = True

            # 检查PIE
            process = await asyncio.create_subprocess_exec(
                "readelf",
                "-h",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if "Type:" in stdout.decode() and "DYN" in stdout.decode() and "PIE" in stdout.decode():
                security["pie"] = True

            # 检查RELRO
            process = await asyncio.create_subprocess_exec(
                "readelf",
                "-l",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            output = stdout.decode()
            if "GNU_RELRO" in output:
                security["relro"] = "Partial"

            process = await asyncio.create_subprocess_exec(
                "readelf",
                "-d",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if "BIND_NOW" in stdout.decode():
                security["relro"] = "Full"

            # 检查RPATH
            if "RPATH" in stdout.decode():
                security["rpath"] = True

            # 检查RUNPATH
            if "RUNPATH" in stdout.decode():
                security["runpath"] = True

            # 检查是否stripped符号
            process = await asyncio.create_subprocess_exec(
                "readelf",
                "-s",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if "Symbol table '.symtab' contains" not in stdout.decode():
                security["symbols"] = False

        except Exception as e:
            logger.warning(f"获取安全特性时出错: {e}")

        return security

    async def _get_imports(self, file_path: str) -> List[Dict[str, str]]:
        """获取导入函数

        Args:
            file_path: 文件路径

        Returns:
            导入函数列表
        """
        imports = []

        try:
            # 使用objdump获取导入函数
            process = await asyncio.create_subprocess_exec(
                "objdump",
                "-T",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.warning(f"获取导入函数失败: {stderr.decode()}")
                return imports

            output = stdout.decode()

            # 解析输出
            for line in output.splitlines():
                line = line.strip()
                if "*UND*" in line:
                    parts = line.split()
                    if len(parts) >= 6:
                        name = parts[-1]
                        imports.append({"name": name, "type": "UND"})

        except Exception as e:
            logger.warning(f"获取导入函数时出错: {e}")

        return imports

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

        except Exception as e:
            logger.warning(f"获取字符串时出错: {e}")

        return strings

    async def _get_disassembly(self, file_path: str, max_functions: int = 10) -> Dict[str, str]:
        """获取反汇编代码

        Args:
            file_path: 文件路径
            max_functions: 最大函数数量

        Returns:
            反汇编结果
        """
        disassembly = {}

        try:
            # 获取函数符号
            process = await asyncio.create_subprocess_exec(
                "readelf",
                "-s",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            output = stdout.decode()

            # 解析符号表，找出函数
            functions = []
            for line in output.splitlines():
                if "FUNC" in line:
                    parts = line.split()
                    if len(parts) >= 8:
                        name = parts[7]
                        if name not in ["_init", "_fini", "_start"]:
                            functions.append(name)

            # 限制函数数量
            functions = functions[:max_functions]

            # 获取反汇编
            for func in functions:
                try:
                    process = await asyncio.create_subprocess_exec(
                        "objdump",
                        "-d",
                        "--demangle",
                        file_path,
                        "-j",
                        ".text",
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    stdout, stderr = await process.communicate()

                    output = stdout.decode()

                    # 提取特定函数的反汇编
                    func_asm = self._extract_function_asm(output, func)
                    if func_asm:
                        disassembly[func] = func_asm

                except Exception as e:
                    logger.warning(f"获取函数{func}的反汇编时出错: {e}")

        except Exception as e:
            logger.warning(f"获取反汇编时出错: {e}")

        return disassembly

    def _extract_function_asm(self, objdump_output: str, function_name: str) -> str:
        """从objdump输出中提取特定函数的汇编代码

        Args:
            objdump_output: objdump命令输出
            function_name: 函数名

        Returns:
            函数的汇编代码
        """
        lines = objdump_output.splitlines()
        start_index = -1
        end_index = -1

        # 查找函数开始位置
        for i, line in enumerate(lines):
            if f"<{function_name}>:" in line:
                start_index = i
                break

        if start_index == -1:
            return ""

        # 查找函数结束位置（下一个函数的开始位置）
        for i in range(start_index + 1, len(lines)):
            if ">:" in lines[i] and "<" in lines[i]:
                end_index = i
                break

        # 如果没有找到下一个函数，使用文件末尾
        if end_index == -1:
            end_index = len(lines)

        # 提取汇编代码
        asm_code = "\n".join(lines[start_index:end_index])
        return asm_code

    async def _get_control_flow(self, file_path: str) -> Dict[str, Any]:
        """获取控制流图

        Args:
            file_path: 文件路径

        Returns:
            控制流信息
        """
        # 这里只是一个简单的占位实现
        # 实际情况下，您可能需要使用更专业的工具，如angr, radare2等
        return {"note": "控制流分析需要更专业的工具", "available": False}

    async def _scan_vulnerabilities(self, file_path: str) -> List[Dict[str, Any]]:
        """扫描漏洞

        Args:
            file_path: 文件路径

        Returns:
            漏洞列表
        """
        vulnerabilities = []

        # 检查基本安全特性
        security = await self._get_security_features(file_path)

        # 根据安全特性判断
        if not security.get("nx", False):
            vulnerabilities.append(
                {
                    "name": "Executable Stack",
                    "severity": "高",
                    "description": "可执行栈允许攻击者注入并执行恶意代码",
                    "mitigation": "编译时启用NX保护 (-z noexecstack)",
                }
            )

        if not security.get("canary", False):
            vulnerabilities.append(
                {
                    "name": "No Stack Protector",
                    "severity": "中",
                    "description": "缺少栈保护器使二进制文件容易受到栈溢出攻击",
                    "mitigation": "编译时启用栈保护 (-fstack-protector-all)",
                }
            )

        if not security.get("pie", False):
            vulnerabilities.append(
                {
                    "name": "No PIE",
                    "severity": "中",
                    "description": "非位置独立可执行文件使ASLR效果降低",
                    "mitigation": "编译为PIE (-pie)",
                }
            )

        if security.get("relro", "") != "Full":
            vulnerabilities.append(
                {
                    "name": "No Full RELRO",
                    "severity": "中",
                    "description": "没有完全RELRO保护，GOT覆盖攻击风险增加",
                    "mitigation": "编译时启用完全RELRO (-Wl,-z,relro,-z,now)",
                }
            )

        # 检查危险函数的使用
        imports = await self._get_imports(file_path)
        dangerous_functions = [
            "strcpy",
            "strcat",
            "sprintf",
            "gets",
            "scanf",
            "printf",
            "memcpy",
            "system",
            "execve",
            "execl",
            "execlp",
            "execle",
            "execv",
            "execvp",
            "execvpe",
        ]

        for imp in imports:
            if imp["name"] in dangerous_functions:
                vulnerabilities.append(
                    {
                        "name": f"使用危险函数: {imp['name']}",
                        "severity": "中",
                        "description": f"函数{imp['name']}可能导致缓冲区溢出或命令注入",
                        "mitigation": f"使用更安全的替代函数，如{'strncpy' if 'strcpy' == imp['name'] else 'snprintf'}",
                    }
                )

        return vulnerabilities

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

    async def _perform_ai_analysis(
        self, file_path: str, analysis_result: Dict[str, Any]
    ) -> Dict[str, Any]:
        """使用AI服务增强ELF分析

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
            elf_info = {
                "file_name": analysis_result["file_info"]["name"],
                "file_size": analysis_result["file_info"]["size"],
                "architecture": analysis_result["elf_header"]["architecture"],
                "bits": analysis_result["elf_header"]["bits"],
                "type": analysis_result["elf_header"]["type"],
                "entry_point": analysis_result["elf_header"]["entry_point"],
                "shared_libraries": analysis_result["dynamics"]["shared_libraries"],
                "security_features": analysis_result["security_features"],
            }

            # 提取导入函数
            if "imports" in analysis_result:
                elf_info["imports"] = [imp["name"] for imp in analysis_result["imports"][:50]]

            # 提取字符串（限制数量，避免提示词过长）
            if "strings" in analysis_result:
                # 只选择可能有意义的字符串
                interesting_strings = []
                interesting_prefixes = [
                    "http",
                    "ftp",
                    "/",
                    "\\",
                    "lib",
                    ".so",
                    "version",
                    "CVE",
                    "flag",
                    "pass",
                    "user",
                ]

                for s in analysis_result["strings"][:200]:
                    # 只保留可能有意义的字符串
                    if any(s.startswith(prefix) for prefix in interesting_prefixes) or len(s) > 10:
                        interesting_strings.append(s)

                elf_info["strings"] = interesting_strings[:50]  # 限制数量

            # 提取段信息
            if "sections" in analysis_result:
                interesting_sections = [
                    ".text",
                    ".data",
                    ".bss",
                    ".rodata",
                    ".init",
                    ".fini",
                    ".plt",
                    ".got",
                ]
                sections_info = []

                for section in analysis_result["sections"]:
                    if "Name" in section and section["Name"] in interesting_sections:
                        sections_info.append(
                            {
                                "name": section["Name"],
                                "size": section.get("Size", "unknown"),
                                "flags": section.get("Flg", ""),
                            }
                        )

                elf_info["sections"] = sections_info

            # 提取漏洞信息
            if "vulnerabilities" in analysis_result:
                elf_info["vulnerabilities"] = analysis_result["vulnerabilities"]

            # 构建AI分析提示词
            prompt = f"""
            分析以下ELF二进制文件信息，并提供深入的安全评估和功能分析：

            文件信息:
            - 文件名: {elf_info["file_name"]}
            - 文件大小: {elf_info["file_size"]} 字节
            - 架构: {elf_info["architecture"]}
            - 位数: {elf_info["bits"]}
            - 文件类型: {elf_info["type"]}
            - 入口点: {elf_info["entry_point"]}

            安全特性:
            {json.dumps(elf_info["security_features"], indent=2, ensure_ascii=False)}

            依赖的共享库:
            {json.dumps(elf_info["shared_libraries"], indent=2, ensure_ascii=False) if "shared_libraries" in elf_info else "无"}

            {"导入的函数:" if "imports" in elf_info else ""}
            {json.dumps(elf_info.get("imports", []), indent=2, ensure_ascii=False) if "imports" in elf_info else ""}

            {"关键字符串:" if "strings" in elf_info else ""}
            {json.dumps(elf_info.get("strings", []), indent=2, ensure_ascii=False) if "strings" in elf_info else ""}

            {"关键段信息:" if "sections" in elf_info else ""}
            {json.dumps(elf_info.get("sections", []), indent=2, ensure_ascii=False) if "sections" in elf_info else ""}

            {"已识别的漏洞:" if "vulnerabilities" in elf_info else ""}
            {json.dumps(elf_info.get("vulnerabilities", []), indent=2, ensure_ascii=False) if "vulnerabilities" in elf_info else ""}

            请提供以下分析结果:
            1. 文件总体功能分析：这个二进制文件最可能的功能和用途是什么？
            2. 安全评估：基于文件结构和安全特性的整体安全性评估。
            3. 潜在风险：可能存在的漏洞和风险，以及可能的利用方式。
            4. 加固建议：如何增强这个二进制文件的安全性？
            5. 功能推测：基于导入函数和字符串，这个程序可能实现了哪些功能？

            以JSON格式返回，包含以下字段：file_purpose, security_assessment, potential_risks, hardening_recommendations, functionality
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
                    "functionality",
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

    async def close(self) -> None:
        """关闭适配器并释放资源

        Returns:
            None
        """
        logger.info("关闭ELF适配器")
        # 在这里执行任何需要的清理操作

    def _analyze(self, *args: Any, **kwargs: Any) -> BaseAnalysisResult:
        """Abstract method implementation for BaseAdapter compatibility

        This is a synchronous wrapper that delegates to the async analyze method.
        In practice, analyze() should be called directly for async behavior.

        Args:
            *args: Positional arguments (first arg is typically file_path)
            **kwargs: Keyword arguments (options, analysis_id, etc.)

        Returns:
            BaseAnalysisResult with analysis results
        """
        # This method is required by the abstract BaseAdapter class but
        # ELFAdapter is designed to work asynchronously.
        # Return a basic result indicating this should be called via analyze() instead
        return BaseAnalysisResult(
            status="error",
            metadata={"error": "Use async analyze() method instead of sync _analyze()"},
        )
