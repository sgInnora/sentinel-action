#!/usr/bin/env python3
"""
优化的二进制分析器

提供统一接口用于二进制文件的全面分析，集成反编译、反汇编和结构化分析能力，
支持并行处理、增量分析和缓存优化，以提高大型二进制分析的性能和准确性。
"""

import json
import logging
import multiprocessing
import os
import tempfile
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .utils.decompiler_cache_manager import DecompilerCacheManager
from .utils.decompiler_factory import DecompilerFactory, DecompilerType
from .utils.decompiler_result_processor import DecompilerResultProcessor
from .utils.enhanced_disassembly_collector import (
    DisassemblyFormat,
    DisassemblyTool,
    EnhancedDisassemblyCollector,
)

# 导入自定义组件
from .utils.enhanced_file_type_detector import EnhancedFileTypeDetector


# 日志配置
logger = logging.getLogger("binary_analyzer.optimized_analyzer")


class OptimizedBinaryAnalyzer:
    """优化的二进制分析器，整合多种分析能力，提供统一接口"""

    def __init__(
        self,
        output_dir: str = "binary_analysis_output",
        cache_dir: str = "binary_analysis_cache",
        max_workers: int = multiprocessing.cpu_count(),
        timeout: int = 600,
        parallel_files: bool = True,
        parallel_functions: bool = True,
        enable_cache: bool = True,
        cache_ttl_days: int = 7,
        auto_detect_tools: bool = True,
        tool_paths: Optional[Dict[str, str]] = None,
        default_disasm_format: DisassemblyFormat = DisassemblyFormat.INTEL,
    ):
        """
        初始化二进制分析器

        Args:
            output_dir: 输出目录
            cache_dir: 缓存目录
            max_workers: 最大工作线程数
            timeout: 分析超时（秒）
            parallel_files: 是否并行处理文件
            parallel_functions: 是否并行处理函数
            enable_cache: 是否启用缓存
            cache_ttl_days: 缓存有效期（天）
            auto_detect_tools: 是否自动检测工具
            tool_paths: 工具路径字典
            default_disasm_format: 默认反汇编格式
        """
        self.output_dir = Path(output_dir)
        self.cache_dir = Path(cache_dir)
        self.max_workers = max_workers
        self.timeout = timeout
        self.parallel_files = parallel_files
        self.parallel_functions = parallel_functions
        self.enable_cache = enable_cache
        self.cache_ttl_days = cache_ttl_days
        self.tool_paths = tool_paths or {}

        # 创建工作目录
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        # 初始化组件
        self.file_detector = EnhancedFileTypeDetector(max_workers=2, cache_results=True)

        self.decompiler_factory = DecompilerFactory(
            cache_dir=str(self.cache_dir / "decompiler"),
            max_workers=max(1, self.max_workers // 2),
            timeout=self.timeout,
            auto_detect=auto_detect_tools,
            enable_cache=enable_cache,
            decompiler_paths=self.tool_paths,
        )

        self.disassembly_collector = EnhancedDisassemblyCollector(
            output_dir=str(self.output_dir / "disassembly"),
            max_workers=max(1, self.max_workers // 2),
            timeout=self.timeout,
            enable_cache=enable_cache,
            cache_ttl=cache_ttl_days * 24 * 60 * 60,
            default_format=default_disasm_format,
            tool_paths=self.tool_paths,
            parallel_functions=parallel_functions,
            auto_tool_selection=auto_detect_tools,
        )

        # 线程池
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers)

        logger.info(f"优化的二进制分析器初始化完成: 工作线程={max_workers}")

    def analyze_binary(
        self, file_path: str, analysis_type: str = "full", options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析二进制文件

        Args:
            file_path: 文件路径
            analysis_type: 分析类型，可选值：'full', 'decompile', 'disassemble', 'structure'
            options: 分析选项

        Returns:
            分析结果字典
        """
        options = options or {}

        # 检查文件是否存在
        if not os.path.exists(file_path):
            return {"error": f"文件不存在: {file_path}", "success": False}

        # 检测文件类型
        file_type = self.file_detector.detect_type(file_path)
        logger.info(f"分析文件 '{file_path}' (类型: {file_type})")

        # 创建输出目录
        basename = os.path.basename(file_path)
        output_path = self.output_dir / f"{basename}_analysis_{int(time.time())}"
        output_path.mkdir(parents=True, exist_ok=True)

        # 根据分析类型执行分析
        if analysis_type == "full":
            return self._perform_full_analysis(file_path, file_type, output_path, options)
        if analysis_type == "decompile":
            return self._perform_decompile_analysis(file_path, file_type, output_path, options)
        if analysis_type == "disassemble":
            return self._perform_disassemble_analysis(file_path, file_type, output_path, options)
        if analysis_type == "structure":
            return self._perform_structure_analysis(file_path, file_type, output_path, options)
        return {"error": f"不支持的分析类型: {analysis_type}", "success": False}

    def _perform_full_analysis(
        self, file_path: str, file_type: str, output_path: Path, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行完整分析"""
        result = {
            "file_path": file_path,
            "file_type": file_type,
            "analysis_type": "full",
            "start_time": time.time(),
            "success": False,
        }

        # 创建各个分析子目录
        decompile_dir = output_path / "decompile"
        disassemble_dir = output_path / "disassemble"
        structure_dir = output_path / "structure"

        decompile_dir.mkdir(exist_ok=True)
        disassemble_dir.mkdir(exist_ok=True)
        structure_dir.mkdir(exist_ok=True)

        # 提交分析任务
        futures = {}

        if self.parallel_files:
            # 反编译任务
            decompile_future = self._executor.submit(
                self._perform_decompile_analysis, file_path, file_type, decompile_dir, options
            )
            futures["decompile"] = decompile_future

            # 反汇编任务
            disassemble_future = self._executor.submit(
                self._perform_disassemble_analysis, file_path, file_type, disassemble_dir, options
            )
            futures["disassemble"] = disassemble_future

            # 结构分析任务
            structure_future = self._executor.submit(
                self._perform_structure_analysis, file_path, file_type, structure_dir, options
            )
            futures["structure"] = structure_future

            # 等待所有任务完成
            for analysis_type, future in futures.items():
                try:
                    analysis_result = future.result()
                    result[analysis_type] = analysis_result
                except Exception as e:
                    logger.error(f"{analysis_type}分析失败: {e}")
                    result[analysis_type] = {"error": str(e), "success": False}
        else:
            # 串行执行分析
            try:
                decompile_result = self._perform_decompile_analysis(
                    file_path, file_type, decompile_dir, options
                )
                result["decompile"] = decompile_result
            except Exception as e:
                logger.error(f"反编译分析失败: {e}")
                result["decompile"] = {"error": str(e), "success": False}

            try:
                disassemble_result = self._perform_disassemble_analysis(
                    file_path, file_type, disassemble_dir, options
                )
                result["disassemble"] = disassemble_result
            except Exception as e:
                logger.error(f"反汇编分析失败: {e}")
                result["disassemble"] = {"error": str(e), "success": False}

            try:
                structure_result = self._perform_structure_analysis(
                    file_path, file_type, structure_dir, options
                )
                result["structure"] = structure_result
            except Exception as e:
                logger.error(f"结构分析失败: {e}")
                result["structure"] = {"error": str(e), "success": False}

        # 检查分析结果
        result["success"] = (
            result.get("decompile", {}).get("success", False)
            or result.get("disassemble", {}).get("success", False)
            or result.get("structure", {}).get("success", False)
        )

        # 添加分析摘要
        result["summary"] = self._create_analysis_summary(result)

        # 记录总耗时
        result["end_time"] = time.time()
        result["duration"] = result["end_time"] - result["start_time"]

        # 保存结果摘要
        summary_path = output_path / "analysis_summary.json"
        try:
            with open(summary_path, "w", encoding="utf-8") as f:
                json.dump(result["summary"], f, indent=2)
        except Exception as e:
            logger.error(f"保存分析摘要失败: {e}")

        return result

    def _perform_decompile_analysis(
        self, file_path: str, file_type: str, output_path: Path, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行反编译分析"""
        result = {
            "file_path": file_path,
            "file_type": file_type,
            "analysis_type": "decompile",
            "start_time": time.time(),
            "success": False,
        }

        # 获取反编译选项
        decompile_options = options.get("decompile", {})

        # 尝试获取函数列表
        function_names = decompile_options.get("functions", [])

        # 全局反编译
        if not function_names:
            # 使用反编译工厂进行全局反编译
            decompile_result = self.decompiler_factory.decompile(
                file_path,
                decompiler_type=None,  # 自动选择最佳反编译器
                options=decompile_options,
            )

            if decompile_result.get("success", False):
                result["decompile_result"] = decompile_result
                result["success"] = True

                # 保存反编译结果
                output_file = output_path / "decompiled_code.c"
                try:
                    with open(output_file, "w", encoding="utf-8") as f:
                        f.write(decompile_result.get("code", ""))
                except Exception as e:
                    logger.error(f"保存反编译代码失败: {e}")
        else:
            # 针对指定函数进行反编译
            function_results = {}

            if self.parallel_functions:
                # 并行反编译函数
                futures = {}

                for function_name in function_names:
                    future = self._executor.submit(
                        self.decompiler_factory.decompile,
                        file_path,
                        function_name,
                        None,  # 自动选择最佳反编译器
                        decompile_options,
                    )
                    futures[future] = function_name

                # 获取结果
                for future, function_name in futures.items():
                    try:
                        func_result = future.result()
                        function_results[function_name] = func_result

                        # 保存函数反编译结果
                        if func_result.get("success", False):
                            output_file = output_path / f"{function_name}.c"
                            try:
                                with open(output_file, "w", encoding="utf-8") as f:
                                    f.write(func_result.get("code", ""))
                            except Exception as e:
                                logger.error(f"保存函数 {function_name} 反编译代码失败: {e}")
                    except Exception as e:
                        logger.error(f"反编译函数 {function_name} 失败: {e}")
                        function_results[function_name] = {"error": str(e), "success": False}
            else:
                # 串行反编译函数
                for function_name in function_names:
                    try:
                        func_result = self.decompiler_factory.decompile(
                            file_path,
                            function_name,
                            None,  # 自动选择最佳反编译器
                            decompile_options,
                        )
                        function_results[function_name] = func_result

                        # 保存函数反编译结果
                        if func_result.get("success", False):
                            output_file = output_path / f"{function_name}.c"
                            try:
                                with open(output_file, "w", encoding="utf-8") as f:
                                    f.write(func_result.get("code", ""))
                            except Exception as e:
                                logger.error(f"保存函数 {function_name} 反编译代码失败: {e}")
                    except Exception as e:
                        logger.error(f"反编译函数 {function_name} 失败: {e}")
                        function_results[function_name] = {"error": str(e), "success": False}

            result["function_results"] = function_results
            result["success"] = any(r.get("success", False) for r in function_results.values())

        # 记录总耗时
        result["end_time"] = time.time()
        result["duration"] = result["end_time"] - result["start_time"]

        # 保存结果摘要
        try:
            with open(output_path / "decompile_summary.json", "w", encoding="utf-8") as f:
                # 创建摘要版本，不包含完整代码
                summary = dict(result)
                if "decompile_result" in summary:
                    if "code" in summary["decompile_result"]:
                        code_snippet = summary["decompile_result"]["code"][:500]
                        summary["decompile_result"]["code"] = f"{code_snippet}... [truncated]"

                json.dump(summary, f, indent=2)
        except Exception as e:
            logger.error(f"保存反编译摘要失败: {e}")

        return result

    def _perform_disassemble_analysis(
        self, file_path: str, file_type: str, output_path: Path, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行反汇编分析"""
        result = {
            "file_path": file_path,
            "file_type": file_type,
            "analysis_type": "disassemble",
            "start_time": time.time(),
            "success": False,
        }

        # 获取反汇编选项
        disassemble_options = options.get("disassemble", {})

        # 指定格式
        if "format" in disassemble_options:
            format_str = disassemble_options["format"].upper()
            try:
                disasm_format = DisassemblyFormat[format_str]
            except KeyError:
                disasm_format = DisassemblyFormat.INTEL
        else:
            disasm_format = DisassemblyFormat.INTEL

        # 指定工具
        disasm_tool = None
        if "tool" in disassemble_options:
            tool_str = disassemble_options["tool"].upper()
            try:
                disasm_tool = DisassemblyTool[tool_str]
            except KeyError:
                disasm_tool = None

        # 执行反汇编
        disasm_result = self.disassembly_collector.collect_disassembly(
            file_path,
            output_path=str(output_path / "disassembly"),
            tool=disasm_tool,
            format=disasm_format,
            options=disassemble_options,
        )

        if disasm_result.get("success", False):
            result["disassemble_result"] = disasm_result
            result["success"] = True

            # 提取统计信息
            function_count = len(disasm_result.get("functions", []))
            section_count = len(disasm_result.get("sections", {}))

            result["stats"] = {
                "function_count": function_count,
                "section_count": section_count,
                "tool": disasm_result.get("tool", "unknown"),
            }
        else:
            result["error"] = disasm_result.get("error", "反汇编失败")

        # 记录总耗时
        result["end_time"] = time.time()
        result["duration"] = result["end_time"] - result["start_time"]

        # 保存结果摘要
        try:
            with open(output_path / "disassemble_summary.json", "w", encoding="utf-8") as f:
                # 创建摘要版本
                summary = {
                    "file_path": result["file_path"],
                    "file_type": result["file_type"],
                    "analysis_type": result["analysis_type"],
                    "success": result["success"],
                    "duration": result["duration"],
                    "stats": result.get("stats", {}),
                }

                if "error" in result:
                    summary["error"] = result["error"]

                json.dump(summary, f, indent=2)
        except Exception as e:
            logger.error(f"保存反汇编摘要失败: {e}")

        return result

    def _perform_structure_analysis(
        self, file_path: str, file_type: str, output_path: Path, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """执行结构分析"""
        result = {
            "file_path": file_path,
            "file_type": file_type,
            "analysis_type": "structure",
            "start_time": time.time(),
            "success": False,
        }

        # 获取结构分析选项
        structure_options = options.get("structure", {})

        try:
            # 使用适当的工具进行结构分析
            if file_type in ["pe", "exe", "dll"]:
                structure_data = self._analyze_pe_structure(file_path, structure_options)
            elif file_type in ["elf", "so"]:
                structure_data = self._analyze_elf_structure(file_path, structure_options)
            elif file_type in ["macho"]:
                structure_data = self._analyze_macho_structure(file_path, structure_options)
            elif file_type in ["apk", "jar"]:
                structure_data = self._analyze_java_structure(file_path, structure_options)
            else:
                structure_data = self._analyze_generic_structure(file_path, structure_options)

            if structure_data:
                result["structure_data"] = structure_data
                result["success"] = True

                # 保存结构数据
                try:
                    with open(output_path / "structure_data.json", "w", encoding="utf-8") as f:
                        json.dump(structure_data, f, indent=2)
                except Exception as e:
                    logger.error(f"保存结构数据失败: {e}")
            else:
                result["error"] = "结构分析未返回有效数据"

        except Exception as e:
            logger.error(f"结构分析失败: {e}")
            result["error"] = str(e)

        # 记录总耗时
        result["end_time"] = time.time()
        result["duration"] = result["end_time"] - result["start_time"]

        # 保存结果摘要
        try:
            with open(output_path / "structure_summary.json", "w", encoding="utf-8") as f:
                # 创建摘要版本
                summary = {
                    "file_path": result["file_path"],
                    "file_type": result["file_type"],
                    "analysis_type": result["analysis_type"],
                    "success": result["success"],
                    "duration": result["duration"],
                }

                if "error" in result:
                    summary["error"] = result["error"]
                elif "structure_data" in result:
                    # 添加结构摘要
                    structure_data = result["structure_data"]
                    summary["structure_summary"] = {}

                    if "header" in structure_data:
                        summary["structure_summary"]["header"] = structure_data["header"]

                    if "sections" in structure_data:
                        summary["structure_summary"]["section_count"] = len(
                            structure_data["sections"]
                        )

                    if "imports" in structure_data:
                        summary["structure_summary"]["import_count"] = len(
                            structure_data["imports"]
                        )

                    if "exports" in structure_data:
                        summary["structure_summary"]["export_count"] = len(
                            structure_data["exports"]
                        )

                json.dump(summary, f, indent=2)
        except Exception as e:
            logger.error(f"保存结构分析摘要失败: {e}")

        return result

    def _analyze_pe_structure(self, file_path: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """分析PE文件结构"""
        result = {}

        try:
            import subprocess

            # 使用objdump获取文件头信息
            try:
                proc = subprocess.run(
                    ["objdump", "-x", file_path],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                )

                if proc.returncode == 0:
                    output = proc.stdout

                    # 提取节信息
                    sections = []
                    section_lines = False

                    for line in output.splitlines():
                        if "Sections:" in line:
                            section_lines = True
                            continue

                        if section_lines and line.strip():
                            if "Idx" in line and "Name" in line:
                                continue

                            parts = line.split()
                            if len(parts) >= 6:
                                sections.append(
                                    {
                                        "name": parts[1],
                                        "size": parts[2],
                                        "vma": parts[3],
                                        "lma": parts[4],
                                        "file_off": parts[5],
                                    }
                                )

                    result["sections"] = sections

                    # 提取文件格式信息
                    for line in output.splitlines():
                        if "file format" in line:
                            result["header"] = {"format": line.strip()}
                            break
            except Exception as e:
                logger.warning(f"使用objdump分析PE结构时出错: {e}")

            # 使用其他命令获取更多信息
            try:
                proc = subprocess.run(
                    ["file", file_path], capture_output=True, text=True, timeout=self.timeout
                )

                if proc.returncode == 0:
                    output = proc.stdout
                    result["file_info"] = output.strip()
            except Exception as e:
                logger.warning(f"使用file分析PE文件时出错: {e}")

            return result

        except ImportError:
            logger.warning("无法导入PE分析所需的库")
            return result

    def _analyze_elf_structure(self, file_path: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """分析ELF文件结构"""
        result = {}

        try:
            import subprocess

            # 使用readelf获取文件头信息
            try:
                proc = subprocess.run(
                    ["readelf", "-h", file_path],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                )

                if proc.returncode == 0:
                    output = proc.stdout

                    header = {}
                    for line in output.splitlines():
                        line = line.strip()
                        if ":" in line:
                            key, value = line.split(":", 1)
                            header[key.strip()] = value.strip()

                    result["header"] = header
            except Exception as e:
                logger.warning(f"使用readelf分析ELF头时出错: {e}")

            # 获取节信息
            try:
                proc = subprocess.run(
                    ["readelf", "-S", file_path],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                )

                if proc.returncode == 0:
                    output = proc.stdout

                    sections = []
                    section_lines = False

                    for line in output.splitlines():
                        if "[Nr] Name" in line:
                            section_lines = True
                            continue

                        if section_lines and line.strip():
                            if "]" in line:
                                parts = line.split("]", 1)
                                if len(parts) == 2:
                                    section_info = {}

                                    # 提取节号
                                    section_info["number"] = parts[0].strip()[1:]

                                    # 提取其他信息
                                    section_parts = parts[1].split()
                                    if len(section_parts) >= 1:
                                        section_info["name"] = section_parts[0]

                                    sections.append(section_info)

                    result["sections"] = sections
            except Exception as e:
                logger.warning(f"使用readelf分析ELF节时出错: {e}")

            # 获取符号表
            try:
                proc = subprocess.run(
                    ["readelf", "-s", file_path],
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                )

                if proc.returncode == 0:
                    output = proc.stdout

                    symbols = []
                    symbol_lines = False

                    for line in output.splitlines():
                        if "Symbol table" in line:
                            symbol_lines = True
                            continue

                        if symbol_lines and line.strip():
                            if "Num:" in line and "Value" in line:
                                continue

                            parts = line.split()
                            if len(parts) >= 7:
                                symbols.append(
                                    {
                                        "number": parts[0],
                                        "value": parts[1],
                                        "size": parts[2],
                                        "type": parts[3],
                                        "binding": parts[4],
                                        "visibility": parts[5],
                                        "name": parts[7] if len(parts) > 7 else "",
                                    }
                                )

                    result["symbols"] = symbols
            except Exception as e:
                logger.warning(f"使用readelf分析ELF符号表时出错: {e}")

            return result

        except ImportError:
            logger.warning("无法导入ELF分析所需的库")
            return result

    def _analyze_macho_structure(self, file_path: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """分析Mach-O文件结构"""
        result = {}

        try:
            import subprocess

            # 使用otool获取文件头信息
            try:
                proc = subprocess.run(
                    ["otool", "-h", file_path], capture_output=True, text=True, timeout=self.timeout
                )

                if proc.returncode == 0:
                    output = proc.stdout

                    header = {"raw": output.strip()}

                    result["header"] = header
            except Exception as e:
                logger.warning(f"使用otool分析Mach-O头时出错: {e}")

            # 获取加载命令
            try:
                proc = subprocess.run(
                    ["otool", "-l", file_path], capture_output=True, text=True, timeout=self.timeout
                )

                if proc.returncode == 0:
                    output = proc.stdout

                    load_commands = []
                    current_command = None

                    for line in output.splitlines():
                        line = line.strip()

                        if "Load command" in line:
                            if current_command:
                                load_commands.append(current_command)

                            current_command = {"raw": line}
                        elif current_command and line:
                            parts = line.split(":", 1)
                            if len(parts) == 2:
                                key = parts[0].strip()
                                value = parts[1].strip()
                                current_command[key] = value

                    if current_command:
                        load_commands.append(current_command)

                    result["load_commands"] = load_commands
            except Exception as e:
                logger.warning(f"使用otool分析Mach-O加载命令时出错: {e}")

            return result

        except ImportError:
            logger.warning("无法导入Mach-O分析所需的库")
            return result

    def _analyze_java_structure(self, file_path: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """分析Java文件(JAR/APK)结构"""
        result = {}

        try:
            import zipfile

            with zipfile.ZipFile(file_path, "r") as zip_file:
                # 获取文件列表
                files = zip_file.namelist()
                result["files"] = files

                # 分析清单文件
                if "META-INF/MANIFEST.MF" in files:
                    try:
                        with zip_file.open("META-INF/MANIFEST.MF") as f:
                            manifest_content = f.read().decode("utf-8", errors="ignore")

                            manifest = {}
                            current_key = None

                            for line in manifest_content.splitlines():
                                line = line.strip()

                                if not line:
                                    continue

                                if line.startswith(" ") and current_key:
                                    # 继续上一行
                                    manifest[current_key] += line
                                elif ":" in line:
                                    parts = line.split(":", 1)
                                    key = parts[0].strip()
                                    value = parts[1].strip()
                                    manifest[key] = value
                                    current_key = key

                            result["manifest"] = manifest
                    except Exception as e:
                        logger.warning(f"分析MANIFEST.MF时出错: {e}")

                # 特殊处理APK
                if file_path.lower().endswith(".apk") or "AndroidManifest.xml" in files:
                    result["type"] = "apk"

                    # 统计文件类型
                    file_types = {
                        "dex": 0,
                        "xml": 0,
                        "class": 0,
                        "properties": 0,
                        "png": 0,
                        "jpg": 0,
                        "so": 0,
                    }

                    for file in files:
                        if file.endswith(".dex"):
                            file_types["dex"] += 1
                        elif file.endswith(".xml"):
                            file_types["xml"] += 1
                        elif file.endswith(".class"):
                            file_types["class"] += 1
                        elif file.endswith(".properties"):
                            file_types["properties"] += 1
                        elif file.endswith(".png"):
                            file_types["png"] += 1
                        elif file.endswith(".jpg") or file.endswith(".jpeg"):
                            file_types["jpg"] += 1
                        elif file.endswith(".so"):
                            file_types["so"] += 1

                    result["file_stats"] = file_types
                else:
                    result["type"] = "jar"

                    # 统计文件类型
                    file_types = {"class": 0, "properties": 0, "xml": 0}

                    for file in files:
                        if file.endswith(".class"):
                            file_types["class"] += 1
                        elif file.endswith(".properties"):
                            file_types["properties"] += 1
                        elif file.endswith(".xml"):
                            file_types["xml"] += 1

                    result["file_stats"] = file_types

                return result

        except (ImportError, zipfile.BadZipFile) as e:
            logger.warning(f"分析Java文件结构时出错: {e}")
            return result

    def _analyze_generic_structure(self, file_path: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """通用文件结构分析"""
        result = {}

        try:
            import subprocess

            # 使用file命令获取文件信息
            try:
                proc = subprocess.run(
                    ["file", file_path], capture_output=True, text=True, timeout=self.timeout
                )

                if proc.returncode == 0:
                    output = proc.stdout
                    result["file_info"] = output.strip()
            except Exception as e:
                logger.warning(f"使用file分析文件时出错: {e}")

            # 使用strings命令提取字符串
            try:
                proc = subprocess.run(
                    ["strings", file_path], capture_output=True, text=True, timeout=self.timeout
                )

                if proc.returncode == 0:
                    output = proc.stdout

                    # 限制字符串数量
                    strings = output.splitlines()
                    result["strings_count"] = len(strings)

                    # 只保留有意义的字符串（至少4个字符）
                    significant_strings = [s for s in strings if len(s) >= 4]

                    # 只保留一定数量的字符串
                    max_strings = options.get("max_strings", 1000)
                    result["strings"] = significant_strings[:max_strings]
            except Exception as e:
                logger.warning(f"使用strings分析文件时出错: {e}")

            return result

        except ImportError:
            logger.warning("无法导入通用文件分析所需的库")
            return result

    def _create_analysis_summary(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """创建分析结果摘要"""
        summary = {
            "file_path": result.get("file_path", ""),
            "file_type": result.get("file_type", ""),
            "analysis_type": result.get("analysis_type", ""),
            "success": result.get("success", False),
            "duration": result.get("duration", 0),
            "timestamp": time.time(),
        }

        # 添加反编译结果摘要
        if "decompile" in result and result["decompile"].get("success", False):
            decompile_summary = {
                "success": result["decompile"].get("success", False),
                "duration": result["decompile"].get("duration", 0),
            }

            # 统计函数数量
            if "decompile_result" in result["decompile"]:
                decompile_result = result["decompile"]["decompile_result"]
                if "functions" in decompile_result:
                    decompile_summary["function_count"] = len(decompile_result["functions"])

                # 添加反编译器信息
                if "decompiler" in decompile_result:
                    decompile_summary["decompiler"] = decompile_result["decompiler"]

            summary["decompile"] = decompile_summary

        # 添加反汇编结果摘要
        if "disassemble" in result and result["disassemble"].get("success", False):
            disassemble_summary = {
                "success": result["disassemble"].get("success", False),
                "duration": result["disassemble"].get("duration", 0),
            }

            # 添加统计信息
            if "stats" in result["disassemble"]:
                disassemble_summary.update(result["disassemble"]["stats"])

            summary["disassemble"] = disassemble_summary

        # 添加结构分析摘要
        if "structure" in result and result["structure"].get("success", False):
            structure_summary = {
                "success": result["structure"].get("success", False),
                "duration": result["structure"].get("duration", 0),
            }

            # 添加文件类型特定信息
            if "structure_data" in result["structure"]:
                structure_data = result["structure"]["structure_data"]

                if "type" in structure_data:
                    structure_summary["type"] = structure_data["type"]

                if "header" in structure_data:
                    structure_summary["has_header_info"] = True

                if "sections" in structure_data:
                    structure_summary["section_count"] = len(structure_data["sections"])

                if "file_stats" in structure_data:
                    structure_summary["file_stats"] = structure_data["file_stats"]

            summary["structure"] = structure_summary

        return summary

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = {"timestamp": time.time()}

        # 添加反编译器统计信息
        decompiler_stats = self.decompiler_factory.get_stats()
        stats["decompiler"] = decompiler_stats

        # 添加反汇编器统计信息
        disassembler_stats = self.disassembly_collector.get_stats()
        stats["disassembler"] = disassembler_stats

        return stats

    def clear_cache(self) -> bool:
        """清除所有缓存"""
        success = True

        if self.enable_cache:
            decompiler_cache_success = self.decompiler_factory.clear_cache()
            disassembler_cache_success = self.disassembly_collector.clear_cache()

            success = decompiler_cache_success and disassembler_cache_success

            # 清除文件检测器缓存
            self.file_detector.clear_cache()

        return success

    def shutdown(self) -> None:
        """关闭分析器，释放资源"""
        # 关闭线程池
        self._executor.shutdown()

        # 关闭组件
        self.decompiler_factory.shutdown()
        self.disassembly_collector.shutdown()
        self.file_detector.shutdown()

        logger.info("优化的二进制分析器已关闭")

    def __del__(self) -> None:
        """析构函数，确保资源释放"""
        try:
            self.shutdown()
        except Exception:
            pass


# 导出
__all__ = ["OptimizedBinaryAnalyzer"]
