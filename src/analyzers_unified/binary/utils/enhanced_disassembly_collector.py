#!/usr/bin/env python3
"""
增强的反汇编收集器

提供高效且灵活的二进制文件反汇编收集功能，支持多种反汇编引擎，
包括智能工具选择、增量采集和并行处理，以提高大型二进制分析的性能。
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from enum import Enum, auto
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .decompiler_cache_manager import DecompilerCacheManager

# 导入自定义组件
from .enhanced_file_type_detector import EnhancedFileTypeDetector


logger = logging.getLogger("binary_analyzer.disassembly_collector")


class DisassemblyFormat(Enum):
    """反汇编格式枚举"""

    INTEL = auto()  # Intel 语法
    ATT = auto()  # AT&T 语法
    MASM = auto()  # Microsoft MASM 语法
    RAW = auto()  # 原始字节码

    def __str__(self) -> Any:
        return self.name.lower()


class DisassemblyTool(Enum):
    """反汇编工具枚举"""

    OBJDUMP = auto()
    RADARE2 = auto()
    GHIDRA = auto()
    CAPSTONE = auto()  # 需要Python库支持
    IDA = auto()  # 可选支持
    BINARY_NINJA = auto()  # 可选支持

    def __str__(self) -> Any:
        return self.name.lower()


class EnhancedDisassemblyCollector:
    """增强的反汇编收集器，支持多种工具和并行处理"""

    def __init__(
        self,
        output_dir: str = "disassembly_output",
        max_workers: int = 4,
        timeout: int = 300,
        enable_cache: bool = True,
        cache_ttl: int = 7 * 24 * 3600,  # 7天缓存
        default_format: DisassemblyFormat = DisassemblyFormat.INTEL,
        tool_paths: Optional[Dict[str, str]] = None,
        parallel_functions: bool = True,
        chunk_size: int = 50,  # 函数分批大小
        auto_tool_selection: bool = True,
    ):
        """
        初始化反汇编收集器

        Args:
            output_dir: 输出目录
            max_workers: 最大工作线程数
            timeout: 反汇编超时（秒）
            enable_cache: 是否启用缓存
            cache_ttl: 缓存有效期（秒）
            default_format: 默认反汇编格式
            tool_paths: 工具路径字典
            parallel_functions: 是否并行处理函数
            chunk_size: 函数分批大小
            auto_tool_selection: 是否自动选择工具
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.max_workers = max_workers
        self.timeout = timeout
        self.enable_cache = enable_cache
        self.cache_ttl = cache_ttl
        self.default_format = default_format
        self.tool_paths = tool_paths or {}
        self.parallel_functions = parallel_functions
        self.chunk_size = chunk_size
        self.auto_tool_selection = auto_tool_selection

        # 初始化线程池
        self._executor = ThreadPoolExecutor(max_workers=max_workers)

        # 初始化文件类型检测器
        self.file_detector = EnhancedFileTypeDetector(max_workers=2)

        # 初始化缓存
        if self.enable_cache:
            self.cache_manager = DecompilerCacheManager(
                cache_dir=str(self.output_dir / "cache"), max_workers=2, default_ttl=cache_ttl
            )
        else:
            self.cache_manager = None

        # 工具可用性状态
        self.tool_status: Dict[DisassemblyTool, Dict[str, Any]] = {}

        # 文件类型与工具映射
        self.file_type_mappings = {
            "pe": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2, DisassemblyTool.GHIDRA],
            "elf": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2, DisassemblyTool.GHIDRA],
            "macho": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2, DisassemblyTool.GHIDRA],
            "class": [DisassemblyTool.GHIDRA, DisassemblyTool.RADARE2],
            "jar": [DisassemblyTool.GHIDRA],
            "apk": [DisassemblyTool.GHIDRA],
            "dex": [DisassemblyTool.GHIDRA, DisassemblyTool.RADARE2],
            "so": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2, DisassemblyTool.GHIDRA],
            "o": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2],
            "a": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2],
            "lib": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2],
            "dll": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2, DisassemblyTool.GHIDRA],
            "exe": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2, DisassemblyTool.GHIDRA],
            "sys": [DisassemblyTool.OBJDUMP, DisassemblyTool.RADARE2, DisassemblyTool.GHIDRA],
            "bin": [DisassemblyTool.RADARE2, DisassemblyTool.GHIDRA],
        }

        # 初始化工具
        if self.auto_tool_selection:
            self._detect_tools()

        logger.info("增强的反汇编收集器初始化完成")

    def _detect_tools(self) -> None:
        """检测可用的反汇编工具"""
        logger.info("检测可用的反汇编工具...")

        futures = {}

        # 提交所有检测任务
        for tool in DisassemblyTool:
            future = self._executor.submit(self._detect_tool, tool)
            futures[future] = tool

        # 等待所有任务完成
        for future in as_completed(futures):
            tool = futures[future]
            try:
                status = future.result()
                self.tool_status[tool] = status
                if status["available"]:
                    logger.info(f"发现可用工具: {tool} ({status.get('version', 'unknown')})")
            except Exception as e:
                logger.error(f"检测工具 {tool} 时出错: {e}")

        # 输出检测结果
        available_tools = [t for t, s in self.tool_status.items() if s.get("available", False)]
        logger.info(f"检测完成: 找到 {len(available_tools)} 个可用工具")

    def _detect_tool(self, tool: DisassemblyTool) -> Dict[str, Any]:
        """
        检测特定反汇编工具是否可用

        Args:
            tool: 工具枚举

        Returns:
            工具状态字典
        """
        status = {
            "available": False,
            "version": None,
            "path": None,
            "formats": [],
            "capabilities": [],
        }

        tool_name = str(tool).lower()

        # 首先检查是否指定了工具路径
        if tool_name in self.tool_paths:
            tool_path = self.tool_paths[tool_name]
        else:
            # 尝试在系统路径中查找
            tool_path = self._find_tool_path(tool)

        if not tool_path:
            logger.debug(f"未找到工具 {tool}")
            return status

        # 检查特定工具
        if tool == DisassemblyTool.OBJDUMP:
            return self._detect_objdump(tool_path)
        if tool == DisassemblyTool.RADARE2:
            return self._detect_radare2(tool_path)
        if tool == DisassemblyTool.GHIDRA:
            return self._detect_ghidra(tool_path)
        if tool == DisassemblyTool.CAPSTONE:
            return self._detect_capstone()
        # IDA和Binary Ninja检测将在未来添加

        return status

    def _find_tool_path(self, tool: DisassemblyTool) -> Optional[str]:
        """查找工具的路径"""
        tool_name = str(tool).lower()

        # 特殊工具名称映射
        tool_cmd_names = {
            "objdump": ["objdump", "llvm-objdump", "gobjdump"],
            "radare2": ["r2", "radare2"],
            "ghidra": ["analyzeHeadless"],
            "capstone": [],  # Python库，不需要可执行文件
            "ida": ["idat", "idat64", "ida", "ida64"],
            "binary_ninja": ["binaryninja"],
        }

        if tool_name not in tool_cmd_names:
            return None

        commands = tool_cmd_names[tool_name]

        # 对于Python库，不需要查找路径
        if not commands:
            if tool == DisassemblyTool.CAPSTONE:
                try:
                    import capstone

                    return "capstone"
                except ImportError:
                    return None
            return None

        # 尝试使用which或where命令查找
        for cmd in commands:
            try:
                if os.name == "posix":
                    proc = subprocess.run(["which", cmd], capture_output=True, text=True)
                else:
                    proc = subprocess.run(["where", cmd], capture_output=True, text=True)

                if proc.returncode == 0:
                    return proc.stdout.strip()
            except (subprocess.SubprocessError, FileNotFoundError):
                pass

        # 检查常见安装位置
        common_paths = {
            "objdump": [
                "/usr/bin/objdump",
                "/usr/local/bin/objdump",
                "C:\\Program Files\\binutils\\bin\\objdump.exe",
            ],
            "radare2": [
                "/usr/bin/radare2",
                "/usr/bin/r2",
                "/usr/local/bin/radare2",
                "/usr/local/bin/r2",
                "C:\\Program Files\\radare2\\radare2.exe",
            ],
            "ghidra": [
                # 对于Ghidra，需要查找analyzeHeadless脚本
                "/opt/ghidra/support/analyzeHeadless",
                "/usr/local/ghidra/support/analyzeHeadless",
                "/Applications/ghidra/support/analyzeHeadless",
                os.path.expanduser("~/ghidra/support/analyzeHeadless"),
                "C:\\Program Files\\Ghidra\\support\\analyzeHeadless.bat",
            ],
            "ida": [
                "/opt/ida/idat64",
                "/Applications/IDA Pro/idat64",
                "C:\\Program Files\\IDA Pro\\idat64.exe",
            ],
            "binary_ninja": [
                "/usr/bin/binaryninja",
                "/Applications/Binary Ninja.app/Contents/MacOS/binaryninja",
                "C:\\Program Files\\Binary Ninja\\binaryninja.exe",
            ],
        }

        if tool_name in common_paths:
            for path in common_paths[tool_name]:
                if os.path.exists(path):
                    return path

        return None

    def _detect_objdump(self, path: str) -> Dict[str, Any]:
        """检测objdump工具"""
        status = {
            "available": False,
            "version": None,
            "path": path,
            "formats": [],
            "capabilities": [],
        }

        try:
            # 运行objdump --version
            proc = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10)

            if proc.returncode == 0:
                status["available"] = True

                # 提取版本号
                first_line = proc.stdout.splitlines()[0]
                status["version"] = first_line.strip()

                # 支持的格式
                status["formats"] = [
                    str(f) for f in [DisassemblyFormat.INTEL, DisassemblyFormat.ATT]
                ]

                # 能力
                status["capabilities"] = [
                    "disassemble",
                    "header_info",
                    "section_info",
                    "symbol_table",
                ]

                # 检查是否是LLVM版本的objdump
                if "LLVM" in proc.stdout:
                    status["is_llvm"] = True
                    status["capabilities"].append("function_analysis")
                else:
                    status["is_llvm"] = False
        except (subprocess.SubprocessError, FileNotFoundError, TimeoutError) as e:
            logger.warning(f"检测objdump失败: {e}")

        return status

    def _detect_radare2(self, path: str) -> Dict[str, Any]:
        """检测radare2工具"""
        status = {
            "available": False,
            "version": None,
            "path": path,
            "formats": [],
            "capabilities": [],
        }

        try:
            # 运行r2 -v
            proc = subprocess.run([path, "-v"], capture_output=True, text=True, timeout=10)

            if proc.returncode == 0:
                status["available"] = True

                # 提取版本号
                first_line = proc.stdout.splitlines()[0]
                status["version"] = first_line.strip()

                # 支持的格式
                status["formats"] = [
                    str(f)
                    for f in [
                        DisassemblyFormat.INTEL,
                        DisassemblyFormat.ATT,
                        DisassemblyFormat.MASM,
                    ]
                ]

                # 能力
                status["capabilities"] = [
                    "disassemble",
                    "header_info",
                    "section_info",
                    "symbol_table",
                    "function_analysis",
                    "cross_references",
                    "string_analysis",
                    "graph_generation",
                ]

                # 检查是否支持反编译（需要r2dec或r2ghidra插件）
                try:
                    proc = subprocess.run(
                        [path, "-qc", "pdg?"], capture_output=True, text=True, timeout=10
                    )
                    if "Usage:" in proc.stdout:
                        status["capabilities"].append("decompile")
                except Exception:
                    pass
        except (subprocess.SubprocessError, FileNotFoundError, TimeoutError) as e:
            logger.warning(f"检测radare2失败: {e}")

        return status

    def _detect_ghidra(self, path: str) -> Dict[str, Any]:
        """检测Ghidra工具"""
        status = {
            "available": False,
            "version": None,
            "path": path,
            "formats": [],
            "capabilities": [],
        }

        try:
            # 创建临时项目目录
            with tempfile.TemporaryDirectory() as temp_dir:
                # 运行Ghidra headless模式
                cmd = [path, temp_dir, "TempProject", "-version"]

                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

                if proc.returncode == 0:
                    status["available"] = True

                    # 提取版本号
                    for line in proc.stdout.splitlines():
                        if "Ghidra version" in line:
                            status["version"] = line.split("Ghidra version")[-1].strip()
                            break

                    # 支持的格式
                    status["formats"] = [
                        str(f)
                        for f in [
                            DisassemblyFormat.INTEL,
                            DisassemblyFormat.ATT,
                            DisassemblyFormat.MASM,
                        ]
                    ]

                    # 能力
                    status["capabilities"] = [
                        "disassemble",
                        "decompile",
                        "header_info",
                        "section_info",
                        "symbol_table",
                        "function_analysis",
                        "cross_references",
                        "string_analysis",
                        "type_reconstruction",
                        "struct_analysis",
                        "graph_generation",
                    ]
        except (subprocess.SubprocessError, FileNotFoundError, TimeoutError) as e:
            logger.warning(f"检测Ghidra失败: {e}")

        return status

    def _detect_capstone(self) -> Dict[str, Any]:
        """检测Capstone库"""
        status = {
            "available": False,
            "version": None,
            "path": "capstone",
            "formats": [],
            "capabilities": [],
        }

        try:
            import capstone

            status["available"] = True
            status["version"] = capstone.__version__

            # 支持的格式
            status["formats"] = [
                str(f)
                for f in [DisassemblyFormat.INTEL, DisassemblyFormat.ATT, DisassemblyFormat.MASM]
            ]

            # 能力
            status["capabilities"] = ["disassemble", "instruction_details"]

            # 检查支持的架构
            status["architectures"] = []

            if hasattr(capstone, "CS_ARCH_X86"):
                status["architectures"].append("x86")
            if hasattr(capstone, "CS_ARCH_ARM"):
                status["architectures"].append("arm")
            if hasattr(capstone, "CS_ARCH_ARM64"):
                status["architectures"].append("arm64")
            if hasattr(capstone, "CS_ARCH_MIPS"):
                status["architectures"].append("mips")
            if hasattr(capstone, "CS_ARCH_PPC"):
                status["architectures"].append("ppc")
            if hasattr(capstone, "CS_ARCH_SPARC"):
                status["architectures"].append("sparc")
            if hasattr(capstone, "CS_ARCH_SYSZ"):
                status["architectures"].append("sysz")
            if hasattr(capstone, "CS_ARCH_XCORE"):
                status["architectures"].append("xcore")
        except ImportError:
            logger.warning("未安装Capstone库")

        return status

    def get_available_tools(self) -> List[DisassemblyTool]:
        """获取所有可用的反汇编工具"""
        return [tool for tool, status in self.tool_status.items() if status.get("available", False)]

    def select_tools(
        self, file_path: str, prefer: Optional[List[DisassemblyTool]] = None
    ) -> List[DisassemblyTool]:
        """
        根据文件类型选择合适的反汇编工具

        Args:
            file_path: 二进制文件路径
            prefer: 优先使用的工具列表

        Returns:
            适合的工具列表，按优先级排序
        """
        if not os.path.exists(file_path):
            logger.error(f"文件不存在: {file_path}")
            return []

        # 检测文件类型
        file_type = self.file_detector.detect_type(file_path)
        logger.debug(f"检测到文件类型: {file_type}")

        # 获取所有可用的工具
        available_tools = self.get_available_tools()
        if not available_tools:
            logger.warning("没有可用的反汇编工具")
            return []

        # 如果指定了优先工具，先检查它们是否可用
        if prefer:
            preferred_available = [t for t in prefer if t in available_tools]
            if preferred_available:
                return preferred_available

        # 根据文件类型选择适合的工具
        if file_type in self.file_type_mappings:
            recommended = self.file_type_mappings[file_type]
            suitable = [t for t in recommended if t in available_tools]
            if suitable:
                return suitable

        # 如果没有特定的推荐，返回所有可用的工具
        return available_tools

    def collect_disassembly(
        self,
        file_path: str,
        output_path: Optional[str] = None,
        tool: Optional[DisassemblyTool] = None,
        format: Optional[DisassemblyFormat] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        收集文件的反汇编信息

        Args:
            file_path: 二进制文件路径
            output_path: 输出路径（可选）
            tool: 指定的反汇编工具（可选）
            format: 反汇编格式（可选）
            options: 反汇编选项（可选）

        Returns:
            包含反汇编信息的字典
        """
        options = options or {}

        # 检查文件是否存在
        if not os.path.exists(file_path):
            return {"error": f"文件不存在: {file_path}", "success": False}

        # 确定输出路径
        if output_path is None:
            basename = os.path.basename(file_path)
            output_path = str(self.output_dir / f"{basename}_disassembly")

        # 确保输出目录存在
        output_dir = os.path.dirname(output_path)
        os.makedirs(output_dir, exist_ok=True)

        # 确定反汇编格式
        disasm_format = format or self.default_format

        # 检查缓存
        cache_key = f"{file_path}:{str(tool) if tool else 'auto'}:{disasm_format!s}"
        if self.enable_cache and self.cache_manager:
            cache_options = dict(options)
            cache_options["format"] = str(disasm_format)
            if tool:
                cache_options["tool"] = str(tool)

            if self.cache_manager.has_cache(file_path, None, cache_key, cache_options):
                logger.debug(f"使用缓存的反汇编结果: {file_path}")
                cache_result = self.cache_manager.get_cache(
                    file_path, None, cache_key, cache_options
                )
                if cache_result:
                    # 如果需要保存到文件，将缓存结果写入文件
                    if options.get("save_to_file", True):
                        self._save_result_to_file(cache_result, output_path)

                    return cache_result

        # 如果未指定工具，选择合适的工具
        if tool is None:
            suitable_tools = self.select_tools(file_path)
            if not suitable_tools:
                return {"error": "没有可用的反汇编工具", "success": False}

            # 使用多引擎并行尝试
            result = self._collect_with_multiple_tools(
                file_path, suitable_tools, disasm_format, options
            )
        else:
            # 检查指定的工具是否可用
            if tool not in self.tool_status or not self.tool_status[tool].get("available", False):
                return {"error": f"工具 {tool} 不可用", "success": False}

            # 使用指定的工具
            result = self._collect_with_tool(file_path, tool, disasm_format, options)

        # 保存结果
        if result.get("success", False) and options.get("save_to_file", True):
            self._save_result_to_file(result, output_path)

        # 缓存结果
        if self.enable_cache and self.cache_manager and result.get("success", False):
            self.cache_manager.save_cache(file_path, result, None, cache_key, cache_options)

        return result

    def _collect_with_multiple_tools(
        self,
        file_path: str,
        tools: List[DisassemblyTool],
        format: DisassemblyFormat,
        options: Dict[str, Any],
    ) -> Dict[str, Any]:
        """使用多个工具并行收集反汇编"""
        if not tools:
            return {"error": "没有可用的反汇编工具", "success": False}

        logger.debug(f"使用多工具并行反汇编: {file_path}")

        # 提交所有反汇编任务
        futures = {}
        for tool in tools:
            future = self._executor.submit(
                self._collect_with_tool, file_path, tool, format, options
            )
            futures[future] = tool

        # 记录结果
        all_results = []
        best_result = None
        fastest_time = float("inf")

        # 等待任务完成
        for future in as_completed(futures):
            tool = futures[future]
            try:
                start_time = time.time()
                result = future.result()
                duration = time.time() - start_time

                # 记录结果
                result["tool"] = str(tool)
                result["duration"] = duration
                all_results.append(result)

                # 如果结果成功且比之前的快，记录为最佳结果
                if result.get("success", False) and duration < fastest_time:
                    best_result = result
                    fastest_time = duration

                # 如果已经找到了成功的结果，可以取消其他任务
                if best_result is not None:
                    for f in futures:
                        if not f.done():
                            f.cancel()
                    break

            except Exception as e:
                logger.warning(f"工具 {tool} 执行失败: {e}")

        # 如果没有成功的结果，返回第一个结果
        if best_result is None and all_results:
            best_result = all_results[0]
        elif best_result is None:
            best_result = {"error": "所有工具都失败了", "success": False}

        # 添加所有尝试的结果
        best_result["all_attempts"] = [
            {
                "tool": r.get("tool"),
                "success": r.get("success", False),
                "duration": r.get("duration"),
            }
            for r in all_results
        ]

        return best_result

    def _collect_with_tool(
        self,
        file_path: str,
        tool: DisassemblyTool,
        format: DisassemblyFormat,
        options: Dict[str, Any],
    ) -> Dict[str, Any]:
        """使用特定工具收集反汇编"""
        logger.debug(f"使用 {tool} 反汇编: {file_path}")

        # 获取工具状态
        tool_status = self.tool_status.get(tool, {})
        if not tool_status.get("available", False):
            return {"error": f"工具 {tool} 不可用", "success": False}

        # 检查工具是否支持指定的格式
        if str(format) not in tool_status.get("formats", []):
            logger.warning(f"工具 {tool} 不支持 {format} 格式，将使用默认格式")

        start_time = time.time()

        try:
            # 根据工具类型调用不同的实现
            if tool == DisassemblyTool.OBJDUMP:
                result = self._collect_with_objdump(file_path, format, tool_status["path"], options)
            elif tool == DisassemblyTool.RADARE2:
                result = self._collect_with_radare2(file_path, format, tool_status["path"], options)
            elif tool == DisassemblyTool.GHIDRA:
                result = self._collect_with_ghidra(file_path, format, tool_status["path"], options)
            elif tool == DisassemblyTool.CAPSTONE:
                result = self._collect_with_capstone(file_path, format, options)
            else:
                return {"error": f"不支持的工具类型: {tool}", "success": False}

            duration = time.time() - start_time
            result["duration"] = duration
            result["tool"] = str(tool)

            return result

        except Exception as e:
            logger.error(f"反汇编 {file_path} 时出错: {e}")
            return {
                "error": str(e),
                "success": False,
                "duration": time.time() - start_time,
                "tool": str(tool),
            }

    def _collect_with_objdump(
        self, file_path: str, format: DisassemblyFormat, objdump_path: str, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """使用objdump收集反汇编"""
        # 基本结果结构
        result = {
            "file_path": file_path,
            "tool": "objdump",
            "format": str(format),
            "success": False,
            "sections": {},
            "functions": [],
            "symbols": [],
        }

        # 构建命令
        cmd = [objdump_path]

        # 添加反汇编格式选项
        if format == DisassemblyFormat.INTEL:
            cmd.append("-M")
            cmd.append("intel")
        elif format == DisassemblyFormat.ATT:
            cmd.append("-M")
            cmd.append("att")

        # 常用选项
        cmd.extend(["-d", "--no-show-raw-insn"])

        # 添加文件路径
        cmd.append(file_path)

        try:
            # 运行objdump获取反汇编
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)

            if proc.returncode != 0:
                return {"error": f"objdump返回错误: {proc.stderr}", "success": False}

            # 解析反汇编结果
            disassembly = proc.stdout

            # 提取函数和节信息
            functions, sections = self._parse_objdump_output(disassembly)

            result["functions"] = functions
            result["sections"] = sections
            result["success"] = True

            # 获取符号表
            cmd = [objdump_path, "-t", file_path]
            try:
                symbols_proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=self.timeout
                )

                if symbols_proc.returncode == 0:
                    symbols = self._parse_objdump_symbols(symbols_proc.stdout)
                    result["symbols"] = symbols
            except Exception as e:
                logger.warning(f"获取符号表时出错: {e}")

            # 获取文件头信息
            cmd = [objdump_path, "-f", file_path]
            try:
                header_proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=self.timeout
                )

                if header_proc.returncode == 0:
                    header_info = self._parse_objdump_header(header_proc.stdout)
                    result["header"] = header_info
            except Exception as e:
                logger.warning(f"获取文件头信息时出错: {e}")

            return result

        except subprocess.TimeoutExpired:
            return {"error": f"objdump超时(>{self.timeout}秒)", "success": False}
        except Exception as e:
            return {"error": f"使用objdump时出错: {e!s}", "success": False}

    def _parse_objdump_output(self, output: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """解析objdump输出"""
        functions = []
        sections = {}

        current_section = None
        current_function = None

        # 提取节和函数信息
        for line in output.splitlines():
            line = line.strip()

            # 节信息
            if line.startswith("Disassembly of section"):
                section_name = line.split("Disassembly of section")[1].strip().strip(":")
                current_section = section_name
                sections[current_section] = {"name": current_section, "functions": []}
                continue

            # 函数信息
            if current_section and line and ">" in line and ":" in line:
                parts = line.split(":")
                if len(parts) >= 2:
                    addr_and_name = parts[0].strip()
                    addr_parts = addr_and_name.split()

                    if len(addr_parts) >= 2:
                        address = addr_parts[0].strip()
                        name = addr_parts[1].strip("<>")

                        current_function = {
                            "name": name,
                            "address": address,
                            "section": current_section,
                            "instructions": [],
                        }

                        functions.append(current_function)

                        if current_section in sections:
                            sections[current_section]["functions"].append(name)

            # 指令信息
            if (
                current_function
                and line
                and ":" in line
                and not line.startswith("Disassembly of section")
            ):
                parts = line.split(":", 1)
                if len(parts) == 2:
                    addr = parts[0].strip()
                    instr = parts[1].strip()

                    if addr and instr:
                        # 分离指令和操作数
                        instr_parts = instr.split(None, 1)
                        if len(instr_parts) == 2:
                            opcode = instr_parts[0]
                            operands = instr_parts[1]
                        else:
                            opcode = instr
                            operands = ""

                        instruction = {
                            "address": addr,
                            "opcode": opcode,
                            "operands": operands,
                            "raw": instr,
                        }

                        current_function["instructions"].append(instruction)

        return functions, sections

    def _parse_objdump_symbols(self, output: str) -> List[Dict[str, Any]]:
        """解析objdump符号表输出"""
        symbols = []

        for line in output.splitlines():
            line = line.strip()

            # 跳过标题行
            if "SYMBOL TABLE" in line or not line:
                continue

            # 尝试解析符号行
            parts = line.split()
            if len(parts) >= 2:
                try:
                    addr = parts[0].strip()

                    # 查找符号类型和名称
                    section = ""
                    sym_type = ""
                    name = ""

                    for i, part in enumerate(parts[1:], 1):
                        if part in ["*ABS*", "*UND*"] or part.startswith("."):
                            section = part
                        elif part in ["g", "l", "u", "!"] or len(part) == 1:
                            sym_type = part
                        elif i > 1:  # 名称通常在第三列之后
                            name = " ".join(parts[i:])
                            break

                    if name:
                        symbol = {
                            "address": addr,
                            "name": name,
                            "section": section,
                            "type": sym_type,
                        }
                        symbols.append(symbol)

                except Exception as e:
                    logger.debug(f"解析符号行失败: {line} - {e}")

        return symbols

    def _parse_objdump_header(self, output: str) -> Dict[str, Any]:
        """解析objdump文件头输出"""
        header = {}

        for line in output.splitlines():
            line = line.strip()

            if "file format" in line:
                header["format"] = line.split("file format")[1].strip()
            elif "architecture" in line:
                header["architecture"] = line.split("architecture:")[1].strip()
            elif "start address" in line:
                header["start_address"] = line.split("start address")[1].strip()

        return header

    def _collect_with_radare2(
        self, file_path: str, format: DisassemblyFormat, radare2_path: str, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """使用radare2收集反汇编"""
        # 基本结果结构
        result = {
            "file_path": file_path,
            "tool": "radare2",
            "format": str(format),
            "success": False,
            "sections": {},
            "functions": [],
            "symbols": [],
        }

        # 构建命令
        cmd = [radare2_path, "-q"]

        # 默认分析级别
        analyze_level = options.get("analyze_level", 2)
        cmd.extend([f"-a{analyze_level}", file_path])

        # 设置反汇编格式
        disasm_format = "att"
        if format == DisassemblyFormat.INTEL:
            disasm_format = "intel"
        elif format == DisassemblyFormat.MASM:
            disasm_format = "masm"

        # 构建r2命令序列
        r2_commands = [
            # 设置反汇编语法
            f"e asm.syntax={disasm_format}",
            # 分析文件
            "aaa",
            # 获取节信息
            "iS~json",
            # 获取所有函数
            "aflj",
            # 获取符号表
            "isj",
            # 退出r2
            "q",
        ]

        # 使用管道传递命令
        cmd_input = "\n".join(r2_commands)

        try:
            # 执行命令
            proc = subprocess.run(
                cmd, input=cmd_input, capture_output=True, text=True, timeout=self.timeout
            )

            # 检查输出
            if proc.returncode == 0:
                # 处理输出文本
                output = proc.stdout.strip()

                # 尝试提取JSON信息
                try:
                    # 节信息
                    sections_match = re.search(r"\[\{.*\}\]", output)
                    if sections_match:
                        sections_json = sections_match.group(0)
                        sections_data = json.loads(sections_json)

                        # 构建节信息
                        for section in sections_data:
                            section_name = section.get("name", "")
                            if section_name:
                                result["sections"][section_name] = {
                                    "name": section_name,
                                    "address": section.get("vaddr", ""),
                                    "size": section.get("size", 0),
                                    "flags": section.get("flags", ""),
                                    "functions": [],
                                }

                    # 函数信息
                    functions_match = re.search(r"(\[\{.*\}\])", output)
                    if functions_match:
                        functions_json = functions_match.group(1)
                        functions_data = json.loads(functions_json)

                        # 提取函数信息
                        for func in functions_data:
                            function_info = {
                                "name": func.get("name", ""),
                                "address": hex(func.get("offset", 0)),
                                "size": func.get("size", 0),
                                "instructions": [],
                            }

                            # 添加函数到相应的节
                            for section_name, section in result["sections"].items():
                                section_addr = (
                                    int(section.get("address", "0"), 16)
                                    if isinstance(section.get("address"), str)
                                    else section.get("address", 0)
                                )
                                section_size = section.get("size", 0)
                                func_addr = func.get("offset", 0)

                                if section_addr <= func_addr < section_addr + section_size:
                                    section["functions"].append(function_info["name"])
                                    function_info["section"] = section_name
                                    break

                            result["functions"].append(function_info)

                    # 符号信息
                    symbols_match = re.search(r"(\[\{.*\}\])", output)
                    if symbols_match:
                        symbols_json = symbols_match.group(1)
                        symbols_data = json.loads(symbols_json)

                        # 提取符号信息
                        result["symbols"] = symbols_data

                    # 标记成功
                    result["success"] = True

                except (json.JSONDecodeError, IndexError) as e:
                    logger.warning(f"解析radare2输出失败: {e}")
                    result["error"] = f"解析输出失败: {e}"

                # 获取反汇编信息
                disasm_result = self._collect_radare2_disassembly(
                    radare2_path, file_path, disasm_format, result["functions"]
                )
                if disasm_result and "functions" in disasm_result:
                    result["functions"] = disasm_result["functions"]

                return result
            return {"error": f"radare2返回错误: {proc.stderr}", "success": False}

        except subprocess.TimeoutExpired:
            return {"error": f"radare2超时(>{self.timeout}秒)", "success": False}
        except Exception as e:
            return {"error": f"使用radare2时出错: {e!s}", "success": False}

    def _collect_radare2_disassembly(
        self, radare2_path: str, file_path: str, disasm_format: str, functions: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """使用radare2收集函数反汇编"""
        if not functions:
            return None

        result = {"functions": []}

        # 分批处理函数，避免一次处理过多
        batches = []
        current_batch = []

        for func in functions:
            current_batch.append(func)
            if len(current_batch) >= self.chunk_size:
                batches.append(current_batch)
                current_batch = []

        if current_batch:
            batches.append(current_batch)

        # 处理每一批函数
        futures = []

        for batch in batches:
            if self.parallel_functions:
                future = self._executor.submit(
                    self._process_radare2_functions_batch,
                    radare2_path,
                    file_path,
                    disasm_format,
                    batch,
                )
                futures.append(future)
            else:
                # 串行处理
                batch_result = self._process_radare2_functions_batch(
                    radare2_path, file_path, disasm_format, batch
                )
                result["functions"].extend(batch_result.get("functions", []))

        # 等待所有并行任务完成
        if self.parallel_functions:
            for future in as_completed(futures):
                try:
                    batch_result = future.result()
                    result["functions"].extend(batch_result.get("functions", []))
                except Exception as e:
                    logger.warning(f"处理函数批次时出错: {e}")

        return result

    def _process_radare2_functions_batch(
        self, radare2_path: str, file_path: str, disasm_format: str, functions: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """处理一批函数的反汇编"""
        result = {"functions": []}

        # 构建命令
        cmd = [radare2_path, "-q"]
        cmd.extend(["-a2", file_path])

        # 构建r2命令序列
        r2_commands = [
            # 设置反汇编语法
            f"e asm.syntax={disasm_format}",
            # 分析文件
            "aaa",
        ]

        # 每个函数的反汇编命令
        for func in functions:
            func_addr = func.get("address", "")
            if func_addr.startswith("0x"):
                r2_commands.append(f"s {func_addr}")
                r2_commands.append("pdf~json")

        # 退出r2
        r2_commands.append("q")

        # 使用管道传递命令
        cmd_input = "\n".join(r2_commands)

        try:
            # 执行命令
            proc = subprocess.run(
                cmd, input=cmd_input, capture_output=True, text=True, timeout=self.timeout
            )

            # 检查输出
            if proc.returncode == 0:
                # 处理输出文本
                output = proc.stdout.strip()

                # 尝试提取反汇编信息
                function_disasm = {}
                current_function = None

                for line in output.splitlines():
                    # 函数地址行
                    if line.startswith("{"):
                        try:
                            # 尝试解析JSON
                            disasm_data = json.loads(line)

                            # 找到对应的函数
                            for func in functions:
                                func_addr = func.get("address", "")
                                if isinstance(func_addr, str) and func_addr.startswith("0x"):
                                    func_addr_int = int(func_addr, 16)
                                else:
                                    func_addr_int = func_addr

                                if disasm_data.get("offset") == func_addr_int:
                                    instructions = []

                                    # 处理指令
                                    for instr in disasm_data.get("ops", []):
                                        instruction = {
                                            "address": hex(instr.get("offset", 0)),
                                            "opcode": instr.get("opcode", ""),
                                            "type": instr.get("type", ""),
                                            "size": instr.get("size", 0),
                                        }

                                        # 分离opcode和操作数
                                        opcode_parts = instruction["opcode"].split()
                                        if opcode_parts:
                                            instruction["mnemonic"] = opcode_parts[0]
                                            if len(opcode_parts) > 1:
                                                instruction["operands"] = " ".join(opcode_parts[1:])
                                            else:
                                                instruction["operands"] = ""

                                        instructions.append(instruction)

                                    # 更新函数信息
                                    func["instructions"] = instructions
                                    result["functions"].append(func)
                                    break
                        except json.JSONDecodeError:
                            continue

            return result

        except subprocess.TimeoutExpired:
            logger.warning(f"处理函数批次超时(>{self.timeout}秒)")
            return result
        except Exception as e:
            logger.warning(f"处理函数批次时出错: {e!s}")
            return result

    def _collect_with_ghidra(
        self, file_path: str, format: DisassemblyFormat, ghidra_path: str, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """使用Ghidra收集反汇编"""
        # 基本结果结构
        result = {
            "file_path": file_path,
            "tool": "ghidra",
            "format": str(format),
            "success": False,
            "sections": {},
            "functions": [],
            "symbols": [],
        }

        # 创建临时目录
        with tempfile.TemporaryDirectory() as temp_dir:
            project_dir = os.path.join(temp_dir, "ghidra_project")
            os.makedirs(project_dir, exist_ok=True)

            # 输出文件
            output_file = os.path.join(temp_dir, "output.json")

            # 准备Ghidra命令行
            basename = os.path.basename(file_path)
            project_name = f"Project_{basename}"

            # 基本命令
            cmd = [
                ghidra_path,  # 脚本路径
                project_dir,  # 项目目录
                project_name,  # 项目名称
                "-import",  # 导入文件
                file_path,  # 要导入的文件
                "-overwrite",  # 覆盖已有项目
                "-scriptPath",
                temp_dir,  # 脚本路径
            ]

            # 创建Ghidra导出脚本
            script_content = f"""
import os
import json
import ghidra.app.script.GhidraScript
import ghidra.program.model.symbol.SymbolType as SymbolType
import ghidra.program.model.listing.CodeUnit as CodeUnit

def run():
    # 收集程序信息
    program_info = {{
        "name": currentProgram.getName(),
        "language": currentProgram.getLanguage().getLanguageID().toString(),
        "compiler": currentProgram.getCompiler(),
        "creation_date": str(currentProgram.getCreationDate())
    }}

    # 收集节信息
    sections = {{}}
    memory_manager = currentProgram.getMemory()
    for block in memory_manager.getBlocks():
        if block.isInitialized():
            section_name = block.getName()
            sections[section_name] = {{
                "name": section_name,
                "start": "0x%x" % block.getStart().getOffset(),
                "end": "0x%x" % block.getEnd().getOffset(),
                "size": block.getSize(),
                "permissions": str(block.getPermissions()),
                "functions": []
            }}

    # 收集函数信息
    functions = []
    function_manager = currentProgram.getFunctionManager()
    listing = currentProgram.getListing()

    for func in function_manager.getFunctions(True):
        function_info = {{
            "name": func.getName(),
            "address": "0x%x" % func.getEntryPoint().getOffset(),
            "signature": func.getSignature().toString(),
            "size": func.getBody().getNumAddresses(),
            "is_library": func.isLibrary(),
            "instructions": []
        }}

        # 找到函数所在的节
        entry_point = func.getEntryPoint().getOffset()
        for section_name, section in sections.items():
            start = int(section["start"], 16)
            end = int(section["end"], 16)
            if start <= entry_point < end:
                section["functions"].append(function_info["name"])
                function_info["section"] = section_name
                break

        # 收集指令信息
        instruction_count = 0
        max_instructions = 1000  # 限制每个函数的指令数量

        address = func.getEntryPoint()
        while address is not None and listing.getCodeUnitAt(address) is not None and instruction_count < max_instructions:
            code_unit = listing.getCodeUnitAt(address)

            if code_unit is not None and code_unit.isInstruction():
                instruction = code_unit.toString()

                # 分离助记符和操作数
                parts = instruction.split(None, 1)
                mnemonic = parts[0] if parts else ""
                operands = parts[1] if len(parts) > 1 else ""

                instruction_info = {{
                    "address": "0x%x" % address.getOffset(),
                    "mnemonic": mnemonic,
                    "operands": operands,
                    "bytes": "".join(["%02x" % b for b in code_unit.getBytes()]),
                    "raw": instruction
                }}

                function_info["instructions"].append(instruction_info)
                instruction_count += 1

            address = address.add(code_unit.getLength())

        functions.append(function_info)

    # 收集符号信息
    symbols = []
    symbol_table = currentProgram.getSymbolTable()

    for symbol in symbol_table.getAllSymbols(True):
        if symbol.getSource() != SymbolSource.DEFAULT:
            symbol_info = {{
                "name": symbol.getName(),
                "address": "0x%x" % symbol.getAddress().getOffset(),
                "type": str(symbol.getSymbolType()),
                "source": str(symbol.getSource())
            }}
            symbols.append(symbol_info)

    # 输出结果
    result = {{
        "program": program_info,
        "sections": sections,
        "functions": functions,
        "symbols": symbols
    }}

    with open("{output_file.replace("\\", "\\\\")}", "w") as f:
        json.dump(result, f, indent=2)

    print("SUCCESS: Disassembly data written to output file")

run()
"""
            # 写入脚本文件
            script_file = os.path.join(temp_dir, "ExportDisassembly.java")
            with open(script_file, "w", encoding="utf-8") as f:
                f.write(script_content)

            # 添加运行脚本参数
            cmd.extend(["-postScript", "ExportDisassembly.java"])

            # 添加额外选项
            analyze = options.get("analyze", True)
            if analyze:
                cmd.append("-analyze")

            # 执行命令
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)

                # 检查是否成功
                if os.path.exists(output_file):
                    with open(output_file, encoding="utf-8") as f:
                        ghidra_result = json.load(f)

                    # 更新结果
                    result["sections"] = ghidra_result.get("sections", {})
                    result["functions"] = ghidra_result.get("functions", [])
                    result["symbols"] = ghidra_result.get("symbols", [])
                    result["program"] = ghidra_result.get("program", {})
                    result["success"] = True

                    return result
                return {
                    "error": "Ghidra反汇编失败，无法生成输出文件",
                    "success": False,
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                }

            except subprocess.TimeoutExpired:
                return {"error": f"Ghidra反汇编超时(>{self.timeout}秒)", "success": False}
            except Exception as e:
                return {"error": f"使用Ghidra时出错: {e!s}", "success": False}

    def _collect_with_capstone(
        self, file_path: str, format: DisassemblyFormat, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """使用Capstone库收集反汇编"""
        # 基本结果结构
        result = {
            "file_path": file_path,
            "tool": "capstone",
            "format": str(format),
            "success": False,
            "functions": [],
        }

        try:
            # 导入capstone库
            import capstone

            # 检测文件类型
            file_type = self.file_detector.detect_type(file_path)

            # 根据文件类型选择架构
            arch = None
            mode = None

            if file_type in ["pe", "exe", "dll"]:
                arch = capstone.CS_ARCH_X86
                mode = capstone.CS_MODE_32

                # 检查是否是64位
                if self._is_pe_64bit(file_path):
                    mode = capstone.CS_MODE_64
            elif file_type in ["elf", "so"]:
                # 检查ELF架构
                elf_arch = self._get_elf_arch(file_path)

                if elf_arch == "x86_64":
                    arch = capstone.CS_ARCH_X86
                    mode = capstone.CS_MODE_64
                elif elf_arch == "x86":
                    arch = capstone.CS_ARCH_X86
                    mode = capstone.CS_MODE_32
                elif elf_arch.startswith("arm"):
                    arch = capstone.CS_ARCH_ARM
                    mode = capstone.CS_MODE_ARM
                    if "64" in elf_arch:
                        arch = capstone.CS_ARCH_ARM64
                elif elf_arch.startswith("mips"):
                    arch = capstone.CS_ARCH_MIPS
                    mode = capstone.CS_MODE_MIPS32
                    if "64" in elf_arch:
                        mode = capstone.CS_MODE_MIPS64
            elif file_type in ["macho"]:
                # 检查Mach-O架构
                macho_arch = self._get_macho_arch(file_path)

                if macho_arch == "x86_64":
                    arch = capstone.CS_ARCH_X86
                    mode = capstone.CS_MODE_64
                elif macho_arch == "i386":
                    arch = capstone.CS_ARCH_X86
                    mode = capstone.CS_MODE_32
                elif macho_arch.startswith("arm"):
                    if "64" in macho_arch:
                        arch = capstone.CS_ARCH_ARM64
                        mode = capstone.CS_MODE_ARM
                    else:
                        arch = capstone.CS_ARCH_ARM
                        mode = capstone.CS_MODE_ARM

            # 如果无法确定架构，返回错误
            if arch is None or mode is None:
                return {"error": f"无法确定文件 {file_path} 的架构", "success": False}

            # 根据格式设置选项
            if format == DisassemblyFormat.INTEL:
                if arch == capstone.CS_ARCH_X86:
                    mode |= capstone.CS_MODE_LITTLE_ENDIAN
            elif format == DisassemblyFormat.ATT:
                if arch == capstone.CS_ARCH_X86:
                    mode |= capstone.CS_MODE_LITTLE_ENDIAN | capstone.CS_OPT_SYNTAX_ATT

            # 创建反汇编器
            md = capstone.Cs(arch, mode)
            md.detail = True

            # 读取文件数据
            with open(file_path, "rb") as f:
                file_data = f.read()

            # 简单提取代码段
            code_sections = self._extract_code_sections(file_path, file_type, file_data)

            if not code_sections:
                return {"error": f"无法从文件 {file_path} 中提取代码段", "success": False}

            # 处理每个代码段
            for section_name, section_data in code_sections.items():
                section_addr = section_data.get("address", 0)
                section_data_bytes = section_data.get("data", b"")

                # 创建反汇编结果
                section_result = {
                    "name": section_name,
                    "address": hex(section_addr) if isinstance(section_addr, int) else section_addr,
                    "size": len(section_data_bytes),
                    "instructions": [],
                }

                # 反汇编代码
                for i, (address, size, mnemonic, op_str) in enumerate(
                    md.disasm_lite(section_data_bytes, section_addr)
                ):
                    instruction = {
                        "address": hex(address),
                        "size": size,
                        "mnemonic": mnemonic,
                        "operands": op_str,
                        "raw": f"{mnemonic} {op_str}",
                    }

                    section_result["instructions"].append(instruction)

                result["functions"].append(section_result)

            result["success"] = True
            return result

        except ImportError:
            return {"error": "未安装Capstone库", "success": False}
        except Exception as e:
            return {"error": f"使用Capstone时出错: {e!s}", "success": False}

    def _is_pe_64bit(self, file_path: str) -> bool:
        """检查PE文件是否为64位"""
        try:
            with open(file_path, "rb") as f:
                # 读取DOS头
                dos_header = f.read(64)

                # 检查MZ签名
                if dos_header[0:2] != b"MZ":
                    return False

                # 获取PE头偏移
                pe_offset = int.from_bytes(dos_header[0x3C:0x40], byteorder="little")

                # 定位到PE头
                f.seek(pe_offset)
                pe_header = f.read(6)

                # 检查PE签名
                if pe_header[0:4] != b"PE\0\0":
                    return False

                # 获取文件类型
                file_type = int.from_bytes(pe_header[4:6], byteorder="little")

                # 0x8664 表示 x86-64
                return file_type == 0x8664
        except Exception:
            return False

    def _get_elf_arch(self, file_path: str) -> str:
        """获取ELF文件架构"""
        try:
            # 使用readelf -h命令
            proc = subprocess.run(["readelf", "-h", file_path], capture_output=True, text=True)

            if proc.returncode == 0:
                output = proc.stdout

                # 查找架构信息
                for line in output.splitlines():
                    if "Machine:" in line:
                        if "X86-64" in line:
                            return "x86_64"
                        if "Intel 80386" in line:
                            return "x86"
                        if "ARM" in line:
                            if "AArch64" in line:
                                return "arm64"
                            return "arm"
                        if "MIPS" in line:
                            if "MIPS64" in line:
                                return "mips64"
                            return "mips"
                        return line.split("Machine:")[1].strip()

            # 备用方法: 使用file命令
            proc = subprocess.run(["file", file_path], capture_output=True, text=True)

            if proc.returncode == 0:
                output = proc.stdout

                if "x86-64" in output or "X86-64" in output:
                    return "x86_64"
                if "Intel 80386" in output or "i386" in output:
                    return "x86"
                if "ARM" in output:
                    if "aarch64" in output or "ARM64" in output:
                        return "arm64"
                    return "arm"
                if "MIPS" in output:
                    if "MIPS64" in output:
                        return "mips64"
                    return "mips"
        except Exception:
            pass

        return "unknown"

    def _get_macho_arch(self, file_path: str) -> str:
        """获取Mach-O文件架构"""
        try:
            # 使用file命令
            proc = subprocess.run(["file", file_path], capture_output=True, text=True)

            if proc.returncode == 0:
                output = proc.stdout

                if "x86_64" in output:
                    return "x86_64"
                if "i386" in output:
                    return "i386"
                if "arm64" in output or "ARM64" in output:
                    return "arm64"
                if "arm" in output or "ARM" in output:
                    return "arm"
        except Exception:
            pass

        return "unknown"

    def _extract_code_sections(
        self, file_path: str, file_type: str, file_data: bytes
    ) -> Dict[str, Dict[str, Any]]:
        """从二进制文件中提取代码段"""
        code_sections = {}

        # 简单实现：提取整个文件作为代码段
        code_sections["default"] = {
            "address": 0,
            "data": file_data[: min(1024 * 1024, len(file_data))],  # 限制大小为1MB
        }

        return code_sections

    def _save_result_to_file(self, result: Dict[str, Any], output_path: str) -> bool:
        """保存结果到文件"""
        try:
            # 确保输出目录存在
            os.makedirs(os.path.dirname(output_path), exist_ok=True)

            # 保存JSON结果
            with open(f"{output_path}.json", "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)

            # 保存文本结果
            with open(f"{output_path}.txt", "w", encoding="utf-8") as f:
                # 写入基本信息
                f.write(f"File: {result.get('file_path', 'unknown')}\n")
                f.write(f"Tool: {result.get('tool', 'unknown')}\n")
                f.write(f"Format: {result.get('format', 'unknown')}\n\n")

                # 写入函数信息
                f.write("Functions:\n")
                for func in result.get("functions", []):
                    f.write(f"\n{func.get('name', 'unknown')} @ {func.get('address', '0x0')}\n")

                    # 写入指令
                    for instr in func.get("instructions", []):
                        address = instr.get("address", "")
                        raw = instr.get("raw", "")
                        f.write(f"  {address}: {raw}\n")

            return True
        except Exception as e:
            logger.error(f"保存结果到文件时出错: {e}")
            return False

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = {"available_tools": len(self.get_available_tools()), "tools": {}}

        # 添加各个工具的信息
        for tool, status in self.tool_status.items():
            if status.get("available", False):
                stats["tools"][str(tool)] = {
                    "version": status.get("version"),
                    "formats": status.get("formats", []),
                    "capabilities": status.get("capabilities", []),
                }

        # 添加缓存信息
        if self.enable_cache and self.cache_manager:
            stats["cache"] = self.cache_manager.get_stats()

        return stats

    def clear_cache(self) -> bool:
        """清除缓存"""
        if self.enable_cache and self.cache_manager:
            return self.cache_manager.clear_all()
        return False

    def shutdown(self) -> None:
        """关闭反汇编收集器，释放资源"""
        self._executor.shutdown()
        self.file_detector.shutdown()

        if self.enable_cache and self.cache_manager:
            self.cache_manager.shutdown()

        logger.info("反汇编收集器已关闭")

    def __del__(self) -> None:
        """析构函数，确保资源释放"""
        try:
            self.shutdown()
        except Exception:
            pass


# 导出
__all__ = ["EnhancedDisassemblyCollector", "DisassemblyTool", "DisassemblyFormat"]
