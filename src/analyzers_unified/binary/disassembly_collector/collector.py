#!/usr/bin/env python3

"""
反汇编和调试资源收集器

自动收集和整理二进制文件的反汇编和调试信息，用于漏洞分析和模型训练。
支持多种格式的二进制文件，并可以从多种工具中收集分析数据。
"""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("disassembly_collector")


class DisassemblyCollector:
    """反汇编资源收集器"""

    def __init__(self, config: Dict[str, Any] = None) -> None:
        """
        初始化反汇编收集器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.logger = logging.getLogger("disassembly_collector")

        # 设置默认工作目录
        self.work_dir = self.config.get("work_dir", os.path.join(os.getcwd(), "disassembly_data"))
        os.makedirs(self.work_dir, exist_ok=True)

        # 设置输出目录
        self.output_dir = self.config.get(
            "output_dir", os.path.join(os.getcwd(), "disassembly_output")
        )
        os.makedirs(self.output_dir, exist_ok=True)

        # 工具路径
        self.tool_paths = {
            "objdump": self.config.get("objdump_path", self._find_tool("objdump")),
            "radare2": self.config.get("radare2_path", self._find_tool("r2")),
            "ida": self.config.get("ida_path", self._find_tool("ida64")),
            "ghidra": self.config.get("ghidra_path", self._find_tool("ghidraRun")),
            "nm": self.config.get("nm_path", self._find_tool("nm")),
        }

        # 线程池大小
        self.max_workers = self.config.get("max_workers", 4)

        # 统计信息
        self.stats = {
            "processed_files": 0,
            "successful_disassemblies": 0,
            "failed_disassemblies": 0,
            "total_functions": 0,
            "start_time": time.time(),
            "end_time": None,
        }

    def _find_tool(self, tool_name: str) -> Optional[str]:
        """
        查找工具路径

        Args:
            tool_name: 工具名称

        Returns:
            工具路径或None
        """
        # 在常见路径中查找工具
        common_paths = [
            "/usr/bin",
            "/usr/local/bin",
            "/opt/local/bin",
            "/bin",
            "/opt/homebrew/bin",
            os.path.expanduser("~/bin"),
        ]

        # 尝试从PATH环境变量中查找
        try:
            result = subprocess.run(
                ["which", tool_name], capture_output=True, text=True, check=False
            )
            if result.returncode == 0:
                return result.stdout.strip()
        except Exception as e:
            self.logger.debug(f"无法使用which查找{tool_name}: {e}")

        # 在常见路径中查找
        for path in common_paths:
            tool_path = os.path.join(path, tool_name)
            if os.path.exists(tool_path) and os.access(tool_path, os.X_OK):
                return tool_path

        self.logger.warning(f"未找到工具: {tool_name}")
        return None

    def collect_from_binary(
        self, binary_path: str, output_dir: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        从单个二进制文件收集反汇编信息

        Args:
            binary_path: 二进制文件路径
            output_dir: 输出目录(可选)

        Returns:
            收集结果
        """
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"二进制文件不存在: {binary_path}")

        # 设置输出目录
        if not output_dir:
            # 使用文件名作为子目录
            file_name = os.path.basename(binary_path)
            file_hash = hashlib.md5(open(binary_path, "rb").read()).hexdigest()[:10]  # nosec B324
            output_dir = os.path.join(self.output_dir, f"{file_name}_{file_hash}")

        os.makedirs(output_dir, exist_ok=True)

        # 分析文件类型
        file_type = self._detect_file_type(binary_path)

        result = {
            "binary_path": binary_path,
            "file_type": file_type,
            "output_dir": output_dir,
            "timestamp": datetime.now().isoformat(),
            "disassembly": {},
            "symbols": {},
            "error": None,
        }

        # 使用多种工具进行反汇编
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_tool = {
                executor.submit(self._collect_with_objdump, binary_path, output_dir): "objdump",
                executor.submit(self._collect_with_radare2, binary_path, output_dir): "radare2",
            }

            for future in as_completed(future_to_tool):
                tool = future_to_tool[future]
                try:
                    tool_result = future.result()
                    result["disassembly"][tool] = tool_result
                except Exception as e:
                    self.logger.error(f"使用{tool}收集失败: {e}")
                    result["disassembly"][tool] = {"error": str(e)}

        # 收集符号信息
        try:
            symbols = self._collect_symbols(binary_path, output_dir)
            result["symbols"] = symbols
        except Exception as e:
            self.logger.error(f"收集符号信息失败: {e}")
            result["symbols"] = {"error": str(e)}

        # 保存元数据
        metadata_file = os.path.join(output_dir, "metadata.json")
        with open(metadata_file, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        # 更新统计
        self.stats["processed_files"] += 1
        if "error" not in result or not result["error"]:
            self.stats["successful_disassemblies"] += 1
        else:
            self.stats["failed_disassemblies"] += 1

        return result

    def collect_from_directory(
        self,
        dir_path: str,
        recursive: bool = True,
        file_pattern: str = r".*\.(so|dll|exe|bin|elf|apk|dylib)$",
    ) -> List[Dict[str, Any]]:
        """
        从目录收集多个二进制文件的反汇编信息

        Args:
            dir_path: 目录路径
            recursive: 是否递归子目录
            file_pattern: 文件名匹配模式

        Returns:
            收集结果列表
        """
        if not os.path.isdir(dir_path):
            raise NotADirectoryError(f"目录不存在: {dir_path}")

        # 查找匹配的文件
        binary_files = []

        if recursive:
            for root, _, files in os.walk(dir_path):
                for file in files:
                    if re.match(file_pattern, file, re.IGNORECASE):
                        binary_files.append(os.path.join(root, file))
        else:
            for file in os.listdir(dir_path):
                file_path = os.path.join(dir_path, file)
                if os.path.isfile(file_path) and re.match(file_pattern, file, re.IGNORECASE):
                    binary_files.append(file_path)

        self.logger.info(f"找到 {len(binary_files)} 个二进制文件")

        # 并行处理文件
        results = []

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_file = {
                executor.submit(self.collect_from_binary, file): file for file in binary_files
            }

            for future in as_completed(future_to_file):
                file = future_to_file[future]
                try:
                    result = future.result()
                    results.append(result)
                    self.logger.info(f"处理完成: {file}")
                except Exception as e:
                    self.logger.error(f"处理失败: {file} - {e}")
                    results.append({"binary_path": file, "error": str(e)})

        # 保存汇总信息
        summary = {
            "total_files": len(binary_files),
            "successful": self.stats["successful_disassemblies"],
            "failed": self.stats["failed_disassemblies"],
            "timestamp": datetime.now().isoformat(),
            "file_list": [r.get("binary_path") for r in results],
        }

        summary_file = os.path.join(self.output_dir, "collection_summary.json")
        with open(summary_file, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

        self.stats["end_time"] = time.time()

        return results

    def _detect_file_type(self, binary_path: str) -> str:
        """
        检测二进制文件类型

        Args:
            binary_path: 二进制文件路径

        Returns:
            文件类型
        """
        # 使用file命令
        try:
            result = subprocess.run(
                ["file", binary_path], capture_output=True, text=True, check=True
            )
            output = result.stdout.lower()

            # 判断类型
            if "elf" in output:
                return "elf"
            if "pe32" in output or "pe32+" in output:
                return "pe"
            if "mach-o" in output:
                return "macho"
            if "jar" in output or "zip" in output:
                # 可能是APK (因为APK也是ZIP格式)
                if binary_path.endswith(".apk"):
                    return "apk"
                return "jar"
            # 尝试从文件扩展名判断
            ext = os.path.splitext(binary_path)[1].lower()
            if ext in [".so", ".elf"]:
                return "elf"
            if ext in [".exe", ".dll", ".sys"]:
                return "pe"
            if ext in [".dylib"]:
                return "macho"
            if ext in [".apk"]:
                return "apk"
            return "unknown"
        except Exception as e:
            self.logger.error(f"检测文件类型失败: {e}")
            # 从扩展名判断
            ext = os.path.splitext(binary_path)[1].lower()
            if ext in [".so", ".elf"]:
                return "elf"
            if ext in [".exe", ".dll", ".sys"]:
                return "pe"
            if ext in [".dylib"]:
                return "macho"
            if ext in [".apk"]:
                return "apk"
            return "unknown"

    def _collect_with_objdump(self, binary_path: str, output_dir: str) -> Dict[str, Any]:
        """
        使用objdump收集反汇编信息

        Args:
            binary_path: 二进制文件路径
            output_dir: 输出目录

        Returns:
            收集结果
        """
        if not self.tool_paths.get("objdump"):
            return {"error": "找不到objdump工具"}

        result = {
            "tool": "objdump",
            "output_file": os.path.join(output_dir, "objdump_disasm.txt"),
            "functions": [],
            "error": None,
        }

        try:
            # 执行objdump反汇编
            cmd = [
                self.tool_paths["objdump"],
                "-d",  # 反汇编
                "-C",  # 解码符号名
                "--no-show-raw-insn",  # 不显示十六进制
                binary_path,
            ]

            with open(result["output_file"], "w", encoding="utf-8") as f:
                subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, check=True)

            # 解析函数
            functions = self._parse_objdump_output(result["output_file"])
            result["functions"] = functions
            result["function_count"] = len(functions)

            self.stats["total_functions"] += len(functions)

            return result
        except Exception as e:
            result["error"] = str(e)
            self.logger.error(f"使用objdump收集失败: {e}")
            return result

    def _collect_with_radare2(self, binary_path: str, output_dir: str) -> Dict[str, Any]:
        """
        使用radare2收集反汇编信息

        Args:
            binary_path: 二进制文件路径
            output_dir: 输出目录

        Returns:
            收集结果
        """
        if not self.tool_paths.get("radare2"):
            return {"error": "找不到radare2工具"}

        result = {
            "tool": "radare2",
            "output_file": os.path.join(output_dir, "radare2_disasm.json"),
            "functions": [],
            "error": None,
        }

        try:
            # 使用radare2进行分析
            cmd = [
                self.tool_paths["radare2"],
                "-c",
                "aaa",  # 进行自动分析
                "-c",
                "aflj",  # 列出函数并输出JSON
                "-qj",  # 安静模式，JSON输出
                binary_path,
            ]

            r2_output = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

            # 保存输出
            with open(result["output_file"], "w", encoding="utf-8") as f:
                f.write(r2_output)

            # 解析函数
            try:
                functions = json.loads(r2_output)
                result["functions"] = functions
                result["function_count"] = len(functions)

                # 提取每个函数的反汇编
                for func in functions:
                    func_name = func.get("name", "")
                    offset = func.get("offset", 0)
                    if func_name:
                        # 获取函数反汇编
                        disasm_cmd = [
                            self.tool_paths["radare2"],
                            "-c",
                            f"s {offset}",  # 跳转到函数地址
                            "-c",
                            "pdf",  # 打印函数反汇编
                            "-q",  # 安静模式
                            binary_path,
                        ]

                        disasm_output = subprocess.run(
                            disasm_cmd, capture_output=True, text=True, check=False
                        ).stdout

                        # 保存到单独文件
                        safe_name = re.sub(r"[^\w]", "_", func_name)
                        func_file = os.path.join(output_dir, f"r2_func_{safe_name}.txt")
                        with open(func_file, "w", encoding="utf-8") as f:
                            f.write(disasm_output)

                        # 添加反汇编路径到函数信息
                        func["disasm_file"] = func_file
            except json.JSONDecodeError:
                result["error"] = "无法解析radare2输出"
                result["functions"] = []

            return result
        except Exception as e:
            result["error"] = str(e)
            self.logger.error(f"使用radare2收集失败: {e}")
            return result

    def _collect_symbols(self, binary_path: str, output_dir: str) -> Dict[str, Any]:
        """
        收集二进制文件的符号信息

        Args:
            binary_path: 二进制文件路径
            output_dir: 输出目录

        Returns:
            符号信息
        """
        if not self.tool_paths.get("nm"):
            return {"error": "找不到nm工具"}

        result = {
            "tool": "nm",
            "output_file": os.path.join(output_dir, "nm_symbols.txt"),
            "symbols": [],
            "error": None,
        }

        try:
            # 执行nm命令
            cmd = [
                self.tool_paths["nm"],
                "-C",  # 解码符号名
                binary_path,
            ]

            with open(result["output_file"], "w", encoding="utf-8") as f:
                subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, check=False)

            # 解析符号
            symbols = self._parse_nm_output(result["output_file"])
            result["symbols"] = symbols
            result["symbol_count"] = len(symbols)

            return result
        except Exception as e:
            result["error"] = str(e)
            self.logger.error(f"收集符号信息失败: {e}")
            return result

    def _parse_objdump_output(self, output_file: str) -> List[Dict[str, Any]]:
        """
        解析objdump输出

        Args:
            output_file: objdump输出文件

        Returns:
            函数列表
        """
        functions = []
        current_function = None
        current_instructions = []

        try:
            with open(output_file, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()

                    # 函数开始行
                    if line and line.endswith(">:"):
                        # 保存上一个函数
                        if current_function:
                            current_function["instructions"] = current_instructions
                            functions.append(current_function)

                        # 提取函数名
                        match = re.match(r"^([0-9a-f]+) <(.+)>:", line)
                        if match:
                            addr, name = match.groups()
                            current_function = {"name": name, "address": addr, "instructions": []}
                            current_instructions = []

                    # 指令行
                    elif current_function and re.match(r"^\s+[0-9a-f]+:", line):
                        current_instructions.append(line)

                # 保存最后一个函数
                if current_function:
                    current_function["instructions"] = current_instructions
                    functions.append(current_function)
        except Exception as e:
            self.logger.error(f"解析objdump输出失败: {e}")

        return functions

    def _parse_nm_output(self, output_file: str) -> List[Dict[str, Any]]:
        """
        解析nm输出

        Args:
            output_file: nm输出文件

        Returns:
            符号列表
        """
        symbols = []

        try:
            with open(output_file, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()

                    # 匹配符号行: 地址 类型 名称
                    if line:
                        parts = line.split(" ", 2)
                        if len(parts) >= 2:
                            # 地址可能缺失
                            if len(parts) == 2:
                                addr = ""
                                sym_type, name = parts
                            else:
                                addr, sym_type, name = parts

                            symbols.append({"address": addr, "type": sym_type, "name": name})
        except Exception as e:
            self.logger.error(f"解析nm输出失败: {e}")

        return symbols

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取收集统计信息

        Returns:
            统计信息
        """
        # 更新结束时间
        if not self.stats["end_time"]:
            self.stats["end_time"] = time.time()

        # 计算耗时
        self.stats["elapsed_time"] = self.stats["end_time"] - self.stats["start_time"]

        return self.stats

    def export_to_csv(self, output_file: Optional[str] = None) -> str:
        """
        导出结果到CSV文件

        Args:
            output_file: 输出文件路径(可选)

        Returns:
            导出的文件路径
        """
        if not output_file:
            output_file = os.path.join(
                self.output_dir, f"disassembly_collection_{int(time.time())}.csv"
            )

        import csv

        # 收集所有函数信息
        all_functions = []

        for root, _, files in os.walk(self.output_dir):
            for file in files:
                if file == "metadata.json":
                    metadata_path = os.path.join(root, file)

                    try:
                        with open(metadata_path, encoding="utf-8") as f:
                            metadata = json.load(f)

                        binary_path = metadata.get("binary_path", "")
                        file_type = metadata.get("file_type", "")

                        # 处理objdump结果
                        if "objdump" in metadata.get("disassembly", {}):
                            objdump_result = metadata["disassembly"]["objdump"]
                            functions = objdump_result.get("functions", [])

                            for func in functions:
                                all_functions.append(
                                    {
                                        "binary": binary_path,
                                        "file_type": file_type,
                                        "tool": "objdump",
                                        "function": func.get("name", ""),
                                        "address": func.get("address", ""),
                                        "instruction_count": len(func.get("instructions", [])),
                                    }
                                )

                        # 处理radare2结果
                        if "radare2" in metadata.get("disassembly", {}):
                            r2_result = metadata["disassembly"]["radare2"]
                            functions = r2_result.get("functions", [])

                            for func in functions:
                                all_functions.append(
                                    {
                                        "binary": binary_path,
                                        "file_type": file_type,
                                        "tool": "radare2",
                                        "function": func.get("name", ""),
                                        "address": str(func.get("offset", "")),
                                        "instruction_count": func.get("size", 0) // 4,  # 估计
                                    }
                                )
                    except Exception as e:
                        self.logger.error(f"处理元数据文件失败: {metadata_path} - {e}")

        # 导出到CSV
        try:
            with open(output_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(
                    f,
                    fieldnames=[
                        "binary",
                        "file_type",
                        "tool",
                        "function",
                        "address",
                        "instruction_count",
                    ],
                )
                writer.writeheader()
                writer.writerows(all_functions)

            self.logger.info(f"已导出 {len(all_functions)} 个函数到 {output_file}")
            return output_file
        except Exception as e:
            self.logger.error(f"导出CSV失败: {e}")
            return ""


class DebugResourceCollector:
    """调试资源收集器"""

    def __init__(self, config: Dict[str, Any] = None) -> None:
        """
        初始化调试资源收集器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.logger = logging.getLogger("debug_resource_collector")

        # 设置默认工作目录
        self.work_dir = self.config.get("work_dir", os.path.join(os.getcwd(), "debug_data"))
        os.makedirs(self.work_dir, exist_ok=True)

        # 设置输出目录
        self.output_dir = self.config.get("output_dir", os.path.join(os.getcwd(), "debug_output"))
        os.makedirs(self.output_dir, exist_ok=True)

        # 工具路径
        self.tool_paths = {
            "gdb": self.config.get("gdb_path", self._find_tool("gdb")),
            "lldb": self.config.get("lldb_path", self._find_tool("lldb")),
            "autogdb": self.config.get(
                "autogdb_path",
                os.path.join(os.path.dirname(__file__), "../../../tools/autogdb/autogdb.py"),
            ),
        }

        # 统计信息
        self.stats = {
            "collected_debug_info": 0,
            "failed_collections": 0,
            "start_time": time.time(),
            "end_time": None,
        }

    def _find_tool(self, tool_name: str) -> Optional[str]:
        """
        查找工具路径

        Args:
            tool_name: 工具名称

        Returns:
            工具路径或None
        """
        # 在常见路径中查找工具
        common_paths = [
            "/usr/bin",
            "/usr/local/bin",
            "/opt/local/bin",
            "/bin",
            "/opt/homebrew/bin",
            os.path.expanduser("~/bin"),
        ]

        # 尝试从PATH环境变量中查找
        try:
            result = subprocess.run(
                ["which", tool_name], capture_output=True, text=True, check=False
            )
            if result.returncode == 0:
                return result.stdout.strip()
        except Exception as e:
            self.logger.debug(f"无法使用which查找{tool_name}: {e}")

        # 在常见路径中查找
        for path in common_paths:
            tool_path = os.path.join(path, tool_name)
            if os.path.exists(tool_path) and os.access(tool_path, os.X_OK):
                return tool_path

        self.logger.warning(f"未找到工具: {tool_name}")
        return None

    def collect_debug_info(
        self, binary_path: str, output_dir: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        收集二进制文件的调试信息

        Args:
            binary_path: 二进制文件路径
            output_dir: 输出目录(可选)

        Returns:
            收集结果
        """
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"二进制文件不存在: {binary_path}")

        # 设置输出目录
        if not output_dir:
            # 使用文件名作为子目录
            file_name = os.path.basename(binary_path)
            file_hash = hashlib.md5(open(binary_path, "rb").read()).hexdigest()[:10]  # nosec B324
            output_dir = os.path.join(self.output_dir, f"{file_name}_{file_hash}_debug")

        os.makedirs(output_dir, exist_ok=True)

        # 分析文件类型
        file_type = self._detect_file_type(binary_path)

        result = {
            "binary_path": binary_path,
            "file_type": file_type,
            "output_dir": output_dir,
            "timestamp": datetime.now().isoformat(),
            "debug_info": {},
            "error": None,
        }

        # 收集调试信息
        try:
            # 检查调试符号
            has_debug_symbols = self._check_debug_symbols(binary_path)
            result["has_debug_symbols"] = has_debug_symbols

            # 收集各种调试信息
            if file_type in ["elf", "pe", "macho"]:
                # 收集GDB调试信息(如果可用)
                if self.tool_paths.get("gdb"):
                    gdb_info = self._collect_with_gdb(binary_path, output_dir)
                    result["debug_info"]["gdb"] = gdb_info

                # 收集LLDB调试信息(如果可用)
                if self.tool_paths.get("lldb") and file_type in ["macho", "elf"]:
                    lldb_info = self._collect_with_lldb(binary_path, output_dir)
                    result["debug_info"]["lldb"] = lldb_info

                # 使用自动GDB分析(如果可用)
                if self.tool_paths.get("autogdb") and self.tool_paths.get("gdb"):
                    autogdb_info = self._collect_with_autogdb(binary_path, output_dir)
                    result["debug_info"]["autogdb"] = autogdb_info

            # 对于APK文件，尝试提取可执行文件
            elif file_type == "apk":
                extracted_binaries = self._extract_binaries_from_apk(binary_path, output_dir)
                result["extracted_binaries"] = extracted_binaries

                # 对提取的每个二进制文件收集调试信息
                for extracted in extracted_binaries:
                    if extracted.get("type") == "elf":
                        bin_path = extracted.get("path")
                        bin_output_dir = os.path.join(output_dir, os.path.basename(bin_path))
                        os.makedirs(bin_output_dir, exist_ok=True)

                        try:
                            bin_result = self.collect_debug_info(bin_path, bin_output_dir)
                            extracted["debug_info"] = bin_result
                        except Exception as e:
                            self.logger.error(f"收集提取的二进制文件调试信息失败: {bin_path} - {e}")
                            extracted["error"] = str(e)

            # 保存元数据
            metadata_file = os.path.join(output_dir, "debug_metadata.json")
            with open(metadata_file, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)

            self.stats["collected_debug_info"] += 1
        except Exception as e:
            self.logger.error(f"收集调试信息失败: {binary_path} - {e}")
            result["error"] = str(e)
            self.stats["failed_collections"] += 1

        return result

    def _detect_file_type(self, binary_path: str) -> str:
        """
        检测二进制文件类型

        Args:
            binary_path: 二进制文件路径

        Returns:
            文件类型
        """
        # 使用file命令
        try:
            result = subprocess.run(
                ["file", binary_path], capture_output=True, text=True, check=True
            )
            output = result.stdout.lower()

            # 判断类型
            if "elf" in output:
                return "elf"
            if "pe32" in output or "pe32+" in output:
                return "pe"
            if "mach-o" in output:
                return "macho"
            if "jar" in output or "zip" in output:
                # 可能是APK (因为APK也是ZIP格式)
                if binary_path.endswith(".apk"):
                    return "apk"
                return "jar"
            # 尝试从文件扩展名判断
            ext = os.path.splitext(binary_path)[1].lower()
            if ext in [".so", ".elf"]:
                return "elf"
            if ext in [".exe", ".dll", ".sys"]:
                return "pe"
            if ext in [".dylib"]:
                return "macho"
            if ext in [".apk"]:
                return "apk"
            return "unknown"
        except Exception as e:
            self.logger.error(f"检测文件类型失败: {e}")
            # 从扩展名判断
            ext = os.path.splitext(binary_path)[1].lower()
            if ext in [".so", ".elf"]:
                return "elf"
            if ext in [".exe", ".dll", ".sys"]:
                return "pe"
            if ext in [".dylib"]:
                return "macho"
            if ext in [".apk"]:
                return "apk"
            return "unknown"

    def _check_debug_symbols(self, binary_path: str) -> bool:
        """
        检查二进制文件是否包含调试符号

        Args:
            binary_path: 二进制文件路径

        Returns:
            是否包含调试符号
        """
        # 对于ELF文件，使用readelf检查调试段
        if self._detect_file_type(binary_path) == "elf":
            try:
                result = subprocess.run(
                    ["readelf", "-S", binary_path], capture_output=True, text=True, check=False
                )
                return ".debug" in result.stdout
            except Exception:
                pass

        # 对于其他类型，使用工具特定方法
        # 这里只是简单检查文件大小，实际应用中应使用更精确的方法
        file_size = os.path.getsize(binary_path)
        return file_size > 1024 * 1024  # 大于1MB可能包含调试信息

    def _collect_with_gdb(self, binary_path: str, output_dir: str) -> Dict[str, Any]:
        """
        使用GDB收集调试信息

        Args:
            binary_path: 二进制文件路径
            output_dir: 输出目录

        Returns:
            收集结果
        """
        if not self.tool_paths.get("gdb"):
            return {"error": "找不到GDB工具"}

        result = {
            "tool": "gdb",
            "output_file": os.path.join(output_dir, "gdb_info.txt"),
            "error": None,
        }

        # 创建GDB脚本
        gdb_script_path = os.path.join(output_dir, "gdb_commands.gdb")
        with open(gdb_script_path, "w", encoding="utf-8") as f:
            f.write("set height 0\n")  # 禁用分页
            f.write("set width 0\n")  # 禁用行截断
            f.write("info functions\n")  # 获取函数信息
            f.write("info variables\n")  # 获取变量信息
            f.write("info types\n")  # 获取类型信息
            f.write("quit\n")  # 退出

        try:
            # 执行GDB
            cmd = [
                self.tool_paths["gdb"],
                "-q",  # 安静模式
                "-x",
                gdb_script_path,  # 执行脚本
                binary_path,
            ]

            with open(result["output_file"], "w", encoding="utf-8") as f:
                subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, check=False)

            # 解析输出提取关键信息
            info = self._parse_gdb_output(result["output_file"])
            result.update(info)

            return result
        except Exception as e:
            result["error"] = str(e)
            self.logger.error(f"使用GDB收集调试信息失败: {e}")
            return result

    def _collect_with_lldb(self, binary_path: str, output_dir: str) -> Dict[str, Any]:
        """
        使用LLDB收集调试信息

        Args:
            binary_path: 二进制文件路径
            output_dir: 输出目录

        Returns:
            收集结果
        """
        if not self.tool_paths.get("lldb"):
            return {"error": "找不到LLDB工具"}

        result = {
            "tool": "lldb",
            "output_file": os.path.join(output_dir, "lldb_info.txt"),
            "error": None,
        }

        # 创建LLDB脚本
        lldb_script_path = os.path.join(output_dir, "lldb_commands.txt")
        with open(lldb_script_path, "w", encoding="utf-8") as f:
            f.write('target create "' + binary_path + '"\n')
            f.write("image list\n")  # 显示加载的模块
            f.write("image dump symtab\n")  # 打印符号表
            f.write("image dump sections\n")  # 打印节信息
            f.write("quit\n")  # 退出

        try:
            # 执行LLDB
            cmd = [
                self.tool_paths["lldb"],
                "-s",
                lldb_script_path,  # 执行脚本
            ]

            with open(result["output_file"], "w", encoding="utf-8") as f:
                subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, check=False)

            return result
        except Exception as e:
            result["error"] = str(e)
            self.logger.error(f"使用LLDB收集调试信息失败: {e}")
            return result

    def _collect_with_autogdb(self, binary_path: str, output_dir: str) -> Dict[str, Any]:
        """
        使用AutoGDB收集调试信息

        Args:
            binary_path: 二进制文件路径
            output_dir: 输出目录

        Returns:
            收集结果
        """
        if not self.tool_paths.get("autogdb") or not self.tool_paths.get("gdb"):
            return {"error": "找不到AutoGDB或GDB工具"}

        result = {
            "tool": "autogdb",
            "output_dir": os.path.join(output_dir, "autogdb_output"),
            "error": None,
        }

        # 创建输出目录
        os.makedirs(result["output_dir"], exist_ok=True)

        try:
            # 执行AutoGDB
            cmd = [
                "python3",
                self.tool_paths["autogdb"],
                "--binary",
                binary_path,
                "--output",
                result["output_dir"],
                "--gdb",
                self.tool_paths["gdb"],
                "--analyze",
            ]

            subprocess.run(cmd, capture_output=True, check=False)

            # 检查生成的文件
            if os.path.exists(os.path.join(result["output_dir"], "analysis_report.json")):
                with open(os.path.join(result["output_dir"], "analysis_report.json")) as f:
                    analysis_report = json.load(f)
                    result["analysis_report"] = analysis_report

            return result
        except Exception as e:
            result["error"] = str(e)
            self.logger.error(f"使用AutoGDB收集调试信息失败: {e}")
            return result

    def _extract_binaries_from_apk(self, apk_path: str, output_dir: str) -> List[Dict[str, Any]]:
        """
        从APK提取二进制文件

        Args:
            apk_path: APK文件路径
            output_dir: 输出目录

        Returns:
            提取的二进制文件列表
        """
        extract_dir = os.path.join(output_dir, "extracted")
        os.makedirs(extract_dir, exist_ok=True)

        result = []

        try:
            # 解压APK
            subprocess.run(["unzip", "-q", "-o", apk_path, "-d", extract_dir], check=False)

            # 查找库文件
            lib_dir = os.path.join(extract_dir, "lib")
            if os.path.exists(lib_dir):
                for arch_dir in os.listdir(lib_dir):
                    arch_path = os.path.join(lib_dir, arch_dir)
                    if os.path.isdir(arch_path):
                        for file in os.listdir(arch_path):
                            if file.endswith(".so"):
                                bin_path = os.path.join(arch_path, file)
                                result.append(
                                    {
                                        "path": bin_path,
                                        "name": file,
                                        "arch": arch_dir,
                                        "type": "elf",
                                    }
                                )

            return result
        except Exception as e:
            self.logger.error(f"提取APK中的二进制文件失败: {e}")
            return []

    def _parse_gdb_output(self, output_file: str) -> Dict[str, Any]:
        """
        解析GDB输出

        Args:
            output_file: GDB输出文件

        Returns:
            解析结果
        """
        result = {"functions": [], "variables": [], "types": []}

        try:
            with open(output_file, encoding="utf-8") as f:
                content = f.read()

            # 解析函数
            functions_match = re.search(
                r"All defined functions:(.*?)(?:All defined variables:|$)", content, re.DOTALL
            )
            if functions_match:
                functions_text = functions_match.group(1)
                # 提取函数
                for line in functions_text.strip().split("\n"):
                    if line.strip():
                        result["functions"].append(line.strip())

            # 解析变量
            variables_match = re.search(
                r"All defined variables:(.*?)(?:All defined types:|$)", content, re.DOTALL
            )
            if variables_match:
                variables_text = variables_match.group(1)
                # 提取变量
                for line in variables_text.strip().split("\n"):
                    if line.strip():
                        result["variables"].append(line.strip())

            # 解析类型
            types_match = re.search(r"All defined types:(.*?)(?:$)", content, re.DOTALL)
            if types_match:
                types_text = types_match.group(1)
                # 提取类型
                for line in types_text.strip().split("\n"):
                    if line.strip():
                        result["types"].append(line.strip())

            result["function_count"] = len(result["functions"])
            result["variable_count"] = len(result["variables"])
            result["type_count"] = len(result["types"])

            return result
        except Exception as e:
            self.logger.error(f"解析GDB输出失败: {e}")
            return {"error": str(e)}

    def collect_from_directory(
        self,
        dir_path: str,
        recursive: bool = True,
        file_pattern: str = r".*\.(so|dll|exe|bin|elf|apk|dylib)$",
    ) -> List[Dict[str, Any]]:
        """
        从目录收集多个二进制文件的调试信息

        Args:
            dir_path: 目录路径
            recursive: 是否递归子目录
            file_pattern: 文件名匹配模式

        Returns:
            收集结果列表
        """
        if not os.path.isdir(dir_path):
            raise NotADirectoryError(f"目录不存在: {dir_path}")

        # 查找匹配的文件
        binary_files = []

        if recursive:
            for root, _, files in os.walk(dir_path):
                for file in files:
                    if re.match(file_pattern, file, re.IGNORECASE):
                        binary_files.append(os.path.join(root, file))
        else:
            for file in os.listdir(dir_path):
                file_path = os.path.join(dir_path, file)
                if os.path.isfile(file_path) and re.match(file_pattern, file, re.IGNORECASE):
                    binary_files.append(file_path)

        self.logger.info(f"找到 {len(binary_files)} 个二进制文件")

        # 串行处理文件（调试收集通常IO密集）
        results = []

        for file in binary_files:
            try:
                result = self.collect_debug_info(file)
                results.append(result)
                self.logger.info(f"处理完成: {file}")
            except Exception as e:
                self.logger.error(f"处理失败: {file} - {e}")
                results.append({"binary_path": file, "error": str(e)})

        # 保存汇总信息
        summary = {
            "total_files": len(binary_files),
            "successful": self.stats["collected_debug_info"],
            "failed": self.stats["failed_collections"],
            "timestamp": datetime.now().isoformat(),
            "file_list": [r.get("binary_path") for r in results],
        }

        summary_file = os.path.join(self.output_dir, "debug_collection_summary.json")
        with open(summary_file, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)

        self.stats["end_time"] = time.time()

        return results

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取收集统计信息

        Returns:
            统计信息
        """
        # 更新结束时间
        if not self.stats["end_time"]:
            self.stats["end_time"] = time.time()

        # 计算耗时
        self.stats["elapsed_time"] = self.stats["end_time"] - self.stats["start_time"]

        return self.stats


# 测试代码
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="反汇编和调试资源收集工具")
    parser.add_argument("--binary", help="要分析的二进制文件")
    parser.add_argument("--directory", help="要分析的目录")
    parser.add_argument("--output", help="输出目录", default="./collector_output")
    parser.add_argument("--debug", action="store_true", help="是否收集调试信息")
    parser.add_argument("--recursive", action="store_true", help="递归处理子目录")
    args = parser.parse_args()

    if args.debug:
        # 使用调试收集器
        collector = DebugResourceCollector(config={"output_dir": args.output})
    else:
        # 使用反汇编收集器
        collector = DisassemblyCollector(config={"output_dir": args.output})

    if args.binary:
        if args.debug:
            result = collector.collect_debug_info(args.binary)
        else:
            result = collector.collect_from_binary(args.binary)
        print(f"处理完成: {args.binary}")
    elif args.directory:
        if args.debug:
            results = collector.collect_from_directory(args.directory, recursive=args.recursive)
        else:
            results = collector.collect_from_directory(args.directory, recursive=args.recursive)
        print(f"处理完成，共处理 {len(results)} 个文件")
    else:
        print("请指定--binary或--directory参数")
