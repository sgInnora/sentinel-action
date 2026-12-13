#!/usr/bin/env python3
"""
Native代码分析器
===============

提供对APK中的.so文件的深度分析能力，包括：
- ARM/ARM64反汇编
- 符号表分析
- 导入导出函数分析
- JNI接口识别
- 安全漏洞检测
"""

import json
import logging
import os
import re
import struct
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class Architecture(Enum):
    """CPU架构枚举"""

    ARM = "armeabi"
    ARM_V7A = "armeabi-v7a"
    ARM64_V8A = "arm64-v8a"
    X86 = "x86"
    X86_64 = "x86_64"
    MIPS = "mips"
    MIPS64 = "mips64"


@dataclass
class NativeFunction:
    """Native函数信息"""

    name: str
    address: int
    size: int
    type: str  # 'exported', 'imported', 'internal'
    is_jni: bool
    assembly_code: List[str]
    called_functions: Set[str]
    strings_used: List[str]
    # c195: 指令计数器——assembly_code 文本从不被消费（只用
    # len()），大 SO（libil2cpp 数十万函数）存指令文本是数 GB
    # 内存浪费的根因；计数器保持 len() 语义
    assembly_count: int = 0


@dataclass
class NativeLibrary:
    """Native库信息"""

    path: str
    name: str
    architecture: Architecture
    size: int
    sections: Dict[str, Dict[str, Any]]
    functions: Dict[str, NativeFunction]
    imports: List[str]
    exports: List[str]
    strings: List[str]
    jni_functions: List[str]
    security_issues: List[Dict[str, Any]]


class NativeCodeAnalyzer:
    """Native代码分析器"""

    # JNI函数模式
    JNI_PATTERNS = [
        r"Java_[a-zA-Z0-9_]+",
        r"JNI_OnLoad",
        r"JNI_OnUnload",
        r"RegisterNatives",
        r"GetMethodID",
        r"CallVoidMethod",
        r"CallObjectMethod",
        r"GetFieldID",
        r"SetFieldID",
    ]

    # 危险函数
    DANGEROUS_FUNCTIONS = {
        "strcpy": "缓冲区溢出风险",
        "strcat": "缓冲区溢出风险",
        "sprintf": "格式化字符串漏洞",
        "gets": "缓冲区溢出风险",
        "scanf": "输入验证不足",
        "system": "命令注入风险",
        "exec": "命令执行",
        "popen": "命令执行",
        "dlopen": "动态加载代码",
        "ptrace": "反调试检测",
    }

    def __init__(self, tools_path: Optional[str] = None) -> None:
        """初始化分析器

        Args:
            tools_path: 工具路径
        """
        self.tools_path = tools_path or os.path.expanduser("~/.innora/tools")

        # 工具路径
        self.objdump_path = self._find_tool("objdump", "aarch64-linux-android-objdump")
        self.readelf_path = self._find_tool("readelf", "aarch64-linux-android-readelf")
        self.nm_path = self._find_tool("nm", "aarch64-linux-android-nm")
        self.strings_path = self._find_tool("strings")

        # 分析结果缓存
        self.libraries: Dict[str, NativeLibrary] = {}

    def _find_tool(self, *names: Any) -> Optional[str]:
        """查找工具路径

        Args:
            names: 工具名称列表

        Returns:
            工具路径
        """
        # 检查系统PATH
        for name in names:
            try:
                result = subprocess.run(["which", name], capture_output=True, text=True, timeout=10)
                if result.returncode == 0:
                    return result.stdout.strip()
            except Exception:
                pass

        # 检查Android NDK
        ndk_path = os.environ.get("ANDROID_NDK_HOME") or os.environ.get("NDK_HOME")
        if ndk_path:
            toolchains_dir = os.path.join(ndk_path, "toolchains", "llvm", "prebuilt")
            if os.path.exists(toolchains_dir):
                for platform in os.listdir(toolchains_dir):
                    bin_dir = os.path.join(toolchains_dir, platform, "bin")
                    for name in names:
                        tool_path = os.path.join(bin_dir, name)
                        if os.path.exists(tool_path):
                            return tool_path

        # 检查自定义工具目录
        for name in names:
            tool_path = os.path.join(self.tools_path, name)
            if os.path.exists(tool_path):
                return tool_path

        return None

    def analyze_native_libs(self, lib_dir: str) -> Dict[str, Any]:
        """分析Native库目录

        Args:
            lib_dir: 库目录路径

        Returns:
            分析结果
        """
        logger.info(f"分析Native库目录: {lib_dir}")

        result = {
            "lib_dir": lib_dir,
            "libraries": {},
            "architectures": [],
            "total_size": 0,
            "security_summary": {"high": 0, "medium": 0, "low": 0},
            "statistics": {},
        }

        # 遍历架构目录
        for arch_dir in os.listdir(lib_dir):
            arch_path = os.path.join(lib_dir, arch_dir)
            if not os.path.isdir(arch_path):
                continue

            try:
                arch = Architecture(arch_dir)
                result["architectures"].append(arch.value)

                # 分析该架构下的所有.so文件
                for so_file in os.listdir(arch_path):
                    if so_file.endswith(".so"):
                        so_path = os.path.join(arch_path, so_file)
                        lib_info = self.analyze_library(so_path, arch)

                        if lib_info:
                            lib_key = f"{arch.value}/{so_file}"
                            self.libraries[lib_key] = lib_info
                            result["libraries"][lib_key] = self._library_to_dict(lib_info)
                            result["total_size"] += lib_info.size

                            # 更新安全统计
                            for issue in lib_info.security_issues:
                                severity = issue.get("severity", "low")
                                result["security_summary"][severity] += 1

            except ValueError:
                logger.warning(f"未知架构: {arch_dir}")

        # 生成统计信息
        result["statistics"] = self._generate_statistics()

        return result

    def analyze_library(self, lib_path: str, arch: Architecture) -> Optional[NativeLibrary]:
        """分析单个Native库

        Args:
            lib_path: 库文件路径
            arch: CPU架构

        Returns:
            库信息
        """
        logger.info(f"分析Native库: {lib_path}")

        if not os.path.exists(lib_path):
            logger.error(f"库文件不存在: {lib_path}")
            return None

        try:
            lib_info = NativeLibrary(
                path=lib_path,
                name=os.path.basename(lib_path),
                architecture=arch,
                size=os.path.getsize(lib_path),
                sections={},
                functions={},
                imports=[],
                exports=[],
                strings=[],
                jni_functions=[],
                security_issues=[],
            )

            # 1. 分析ELF结构
            self._analyze_elf_structure(lib_info)

            # 2. 提取符号表
            self._extract_symbols(lib_info)

            # 3. 反汇编代码
            self._disassemble_code(lib_info)

            # 4. 提取字符串
            self._extract_strings(lib_info)

            # 5. 识别JNI函数
            self._identify_jni_functions(lib_info)

            # 6. 安全分析
            self._security_analysis(lib_info)

            return lib_info

        except Exception as e:
            logger.error(f"分析库失败 {lib_path}: {e}")
            return None

    def _analyze_elf_structure(self, lib_info: NativeLibrary) -> None:
        """分析ELF文件结构

        Args:
            lib_info: 库信息
        """
        if not self.readelf_path:
            logger.warning("readelf工具不存在，跳过ELF结构分析")
            return

        try:
            # 获取段信息
            cmd = [self.readelf_path, "-S", lib_info.path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if result.returncode == 0:
                self._parse_sections(result.stdout, lib_info)

            # 获取程序头
            cmd = [self.readelf_path, "-l", lib_info.path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

            if result.returncode == 0:
                self._parse_program_headers(result.stdout, lib_info)

        except Exception as e:
            logger.error(f"ELF结构分析失败: {e}")

    def _parse_sections(self, output: str, lib_info: NativeLibrary) -> None:
        """解析段信息

        Args:
            output: readelf输出
            lib_info: 库信息
        """
        section_pattern = re.compile(
            r"\[\s*(\d+)\]\s+(\S+)\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)"
        )

        for match in section_pattern.finditer(output):
            idx, name, type_, addr, offset, size = match.groups()

            lib_info.sections[name] = {
                "index": int(idx),
                "type": type_,
                "address": int(addr, 16),
                "offset": int(offset, 16),
                "size": int(size, 16),
            }

    def _parse_program_headers(self, output: str, lib_info: NativeLibrary) -> None:
        """解析程序头

        Args:
            output: readelf输出
            lib_info: 库信息
        """
        # 检查安全特性
        if "GNU_STACK" in output and "RWE" in output:
            lib_info.security_issues.append(
                {
                    "type": "executable_stack",
                    "severity": "high",
                    "description": "可执行栈，存在代码注入风险",
                }
            )

        if "GNU_RELRO" not in output:
            lib_info.security_issues.append(
                {"type": "no_relro", "severity": "medium", "description": "缺少RELRO保护"}
            )

    def _extract_symbols(self, lib_info: NativeLibrary) -> None:
        """提取符号表

        Args:
            lib_info: 库信息
        """
        if not self.nm_path:
            logger.warning("nm工具不存在，跳过符号提取")
            return

        try:
            # c195: Popen 流式逐行——nm 全量符号输出（大 SO
            # 数百万行）不再 capture 进内存
            for args, stype in ((["-D"], "dynamic"), ([], "all")):
                cmd = [self.nm_path, *args, lib_info.path]
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    errors="ignore",
                )
                try:
                    self._parse_symbols_lines(proc.stdout, lib_info, stype)
                finally:
                    proc.stdout.close()
                    proc.wait(timeout=30)

        except Exception as e:
            logger.error(f"符号提取失败: {e}")

    def _parse_symbols_lines(self, lines: Any, lib_info: NativeLibrary, symbol_type: str) -> None:
        """解析符号（c195: 流式逐行版）"""
        symbol_pattern = re.compile(r"([0-9a-fA-F]+)?\s+([A-Za-z])\s+(.+)")

        for line in lines:
            match = symbol_pattern.search(line)
            if not match:
                continue
            addr, type_char, name = match.groups()

            # 判断符号类型
            if type_char in "TtWw":  # 代码段
                func_type = "exported" if type_char.isupper() else "internal"

                if name not in lib_info.functions:
                    lib_info.functions[name] = NativeFunction(
                        name=name,
                        address=int(addr, 16) if addr else 0,
                        size=0,
                        type=func_type,
                        is_jni=False,
                        assembly_code=[],
                        called_functions=set(),
                        strings_used=[],
                    )

                if func_type == "exported":
                    lib_info.exports.append(name)

            elif type_char in "Uu":  # 未定义符号
                lib_info.imports.append(name)

    def _disassemble_code(self, lib_info: NativeLibrary) -> None:
        """反汇编代码

        Args:
            lib_info: 库信息
        """
        if not self.objdump_path:
            logger.warning("objdump工具不存在，跳过反汇编")
            return

        try:
            # 反汇编所有代码
            # c195: Popen 流式逐行——objdump -d 全量输出（大 SO
            # 可达数 GB 文本）不再 capture 进内存
            cmd = [self.objdump_path, "-d", lib_info.path]
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="ignore"
            )
            try:
                self._parse_disassembly_lines(proc.stdout, lib_info)
            finally:
                proc.stdout.close()
                proc.wait(timeout=30)

            # 反汇编特定函数
            for func_name in lib_info.exports[:10]:  # 限制数量避免过慢
                cmd = [
                    self.objdump_path,
                    "-d",
                    f"--start-address=0x{lib_info.functions[func_name].address:x}",
                    lib_info.path,
                ]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)

                if result.returncode == 0:
                    self._parse_function_disassembly(result.stdout, func_name, lib_info)

        except Exception as e:
            logger.error(f"反汇编失败: {e}")

    def _parse_disassembly_lines(self, lines: Any, lib_info: NativeLibrary) -> None:
        """解析反汇编输出（c195: 流式逐行版）"""
        current_function = None
        function_pattern = re.compile(r"([0-9a-fA-F]+)\s+<([^>]+)>:")
        instruction_pattern = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F\s]+)\s+(.+)$")

        for line in lines:
            # 匹配函数开始
            func_match = function_pattern.search(line)
            if func_match:
                addr, name = func_match.groups()
                current_function = name

                if name not in lib_info.functions:
                    lib_info.functions[name] = NativeFunction(
                        name=name,
                        address=int(addr, 16),
                        size=0,
                        type="internal",
                        is_jni=False,
                        assembly_code=[],
                        called_functions=set(),
                        strings_used=[],
                    )

            # 匹配指令
            elif current_function:
                inst_match = instruction_pattern.match(line)
                if inst_match:
                    addr, bytes_, instruction = inst_match.groups()

                    func = lib_info.functions[current_function]
                    func.assembly_count += 1

                    # 提取函数调用
                    if "bl" in instruction or "call" in instruction:
                        called_func = self._extract_called_function(instruction)
                        if called_func:
                            func.called_functions.add(called_func)

    def _parse_function_disassembly(
        self, output: str, func_name: str, lib_info: NativeLibrary
    ) -> None:
        """解析函数反汇编

        Args:
            output: objdump输出
            func_name: 函数名
            lib_info: 库信息
        """
        if func_name not in lib_info.functions:
            return

        func = lib_info.functions[func_name]
        instruction_pattern = re.compile(r"^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F\s]+)\s+(.+)$")

        for line in output.split("\n"):
            match = instruction_pattern.match(line)
            if match:
                addr, bytes_, instruction = match.groups()
                func.assembly_count += 1

                # 更新函数大小
                current_addr = int(addr, 16)
                if current_addr > func.address:
                    func.size = max(func.size, current_addr - func.address + 4)

    def _extract_called_function(self, instruction: str) -> Optional[str]:
        """从指令中提取被调用的函数

        Args:
            instruction: 汇编指令

        Returns:
            函数名
        """
        # ARM/ARM64调用指令
        if "bl" in instruction:
            parts = instruction.split()
            if len(parts) >= 2:
                target = parts[-1]
                if "<" in target and ">" in target:
                    return target.strip("<>")

        # x86调用指令
        elif "call" in instruction:
            parts = instruction.split()
            if len(parts) >= 2:
                target = parts[-1]
                if "<" in target and ">" in target:
                    return target.strip("<>")

        return None

    def _extract_strings(self, lib_info: NativeLibrary) -> None:
        """提取字符串

        Args:
            lib_info: 库信息
        """
        if not self.strings_path:
            # 使用Python内置方法
            try:
                with open(lib_info.path, "rb") as f:
                    data = f.read()

                # 提取可打印字符串
                strings = []
                # c195: bytes 层正则分块提取——逐字节 chr() 建 2 亿
                # 小字符串对象是大 SO 数 GB 内存尖峰的根因
                _pat = re.compile(rb"[ -~]{4,}")
                strings = []
                with open(lib_info.path, "rb") as f:
                    overlap = b""
                    while len(strings) < 1000:
                        chunk = f.read(8 * 1024 * 1024)
                        if not chunk:
                            break
                        buf = overlap + chunk
                        for m in _pat.finditer(buf):
                            strings.append(m.group().decode("ascii", errors="ignore"))
                            if len(strings) >= 1000:
                                break
                        overlap = buf[-8:]

                lib_info.strings = strings[:1000]  # 限制数量

            except Exception as e:
                logger.error(f"字符串提取失败: {e}")

        else:
            try:
                # c195: head 管道——strings 全量输出（大 SO 数百 MB
                # 文本）由 head 在子进程截断，Python 只收 1000 行
                q = chr(39)
                result = subprocess.run(
                    [
                        "sh",
                        "-c",
                        f"{q}{self.strings_path}{q} -n 4 {q}{lib_info.path}{q} | head -1000",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )

                if result.returncode == 0:
                    lib_info.strings = result.stdout.strip().split(chr(10))[:1000]

            except Exception as e:
                logger.error(f"strings命令失败: {e}")

    def _identify_jni_functions(self, lib_info: NativeLibrary) -> None:
        """识别JNI函数

        Args:
            lib_info: 库信息
        """
        # 从导出函数中识别JNI函数
        for func_name in lib_info.exports:
            for pattern in self.JNI_PATTERNS:
                if re.search(pattern, func_name):
                    lib_info.jni_functions.append(func_name)
                    if func_name in lib_info.functions:
                        lib_info.functions[func_name].is_jni = True
                    break

        # 从字符串中识别JNI相关内容
        jni_strings = []
        for string in lib_info.strings:
            if any(pattern in string for pattern in ["RegisterNatives", "GetMethodID", "JNIEnv"]):
                jni_strings.append(string)

        logger.info(f"识别到 {len(lib_info.jni_functions)} 个JNI函数")

    def _security_analysis(self, lib_info: NativeLibrary) -> None:
        """安全分析

        Args:
            lib_info: 库信息
        """
        # 1. 检查危险函数调用
        for func_name, func in lib_info.functions.items():
            for dangerous_func, desc in self.DANGEROUS_FUNCTIONS.items():
                if dangerous_func in func.called_functions:
                    lib_info.security_issues.append(
                        {
                            "type": "dangerous_function",
                            "severity": (
                                "high" if dangerous_func in ["system", "exec"] else "medium"
                            ),
                            "function": func_name,
                            "dangerous_call": dangerous_func,
                            "description": desc,
                        }
                    )

        # 2. 检查反调试技术
        anti_debug_indicators = ["ptrace", "tracerpid", "/proc/self/status", "SIGTRAP"]
        for string in lib_info.strings:
            for indicator in anti_debug_indicators:
                if indicator.lower() in string.lower():
                    lib_info.security_issues.append(
                        {
                            "type": "anti_debug",
                            "severity": "low",
                            "indicator": indicator,
                            "string": string,
                            "description": "可能包含反调试技术",
                        }
                    )
                    break

        # 3. 检查加密相关
        crypto_indicators = ["AES", "DES", "RSA", "MD5", "SHA1", "SHA256"]
        weak_crypto = ["DES", "MD5", "SHA1"]

        for string in lib_info.strings:
            for crypto in crypto_indicators:
                if crypto in string.upper():
                    severity = "medium" if crypto in weak_crypto else "low"
                    lib_info.security_issues.append(
                        {
                            "type": "crypto_usage",
                            "severity": severity,
                            "algorithm": crypto,
                            "string": string,
                            "description": (
                                "使用弱加密算法" if crypto in weak_crypto else "使用加密算法"
                            ),
                        }
                    )
                    break

        # 4. 检查网络相关
        network_indicators = ["socket", "connect", "send", "recv", "http://", "https://"]
        for func_name, func in lib_info.functions.items():
            for indicator in network_indicators:
                if indicator in func.called_functions or any(
                    indicator in s for s in lib_info.strings
                ):
                    lib_info.security_issues.append(
                        {
                            "type": "network_activity",
                            "severity": "low",
                            "function": func_name,
                            "indicator": indicator,
                            "description": "包含网络活动",
                        }
                    )
                    break

    def _library_to_dict(self, lib: NativeLibrary) -> Dict[str, Any]:
        """将库对象转换为字典

        Args:
            lib: 库对象

        Returns:
            字典表示
        """
        return {
            "name": lib.name,
            "architecture": lib.architecture.value,
            "size": lib.size,
            "sections": lib.sections,
            "functions": {
                name: {
                    "address": func.address,
                    "size": func.size,
                    "type": func.type,
                    "is_jni": func.is_jni,
                    "called_functions": list(func.called_functions),
                    "assembly_lines": func.assembly_count or len(func.assembly_code),
                }
                for name, func in lib.functions.items()
            },
            "imports": lib.imports[:100],  # 限制数量
            "exports": lib.exports[:100],
            "strings": lib.strings[:100],
            "jni_functions": lib.jni_functions,
            "security_issues": lib.security_issues,
        }

    def _generate_statistics(self) -> Dict[str, Any]:
        """生成统计信息

        Returns:
            统计信息
        """
        total_functions = sum(len(lib.functions) for lib in self.libraries.values())
        total_imports = sum(len(lib.imports) for lib in self.libraries.values())
        total_exports = sum(len(lib.exports) for lib in self.libraries.values())
        total_jni = sum(len(lib.jni_functions) for lib in self.libraries.values())
        total_issues = sum(len(lib.security_issues) for lib in self.libraries.values())

        return {
            "total_libraries": len(self.libraries),
            "total_functions": total_functions,
            "total_imports": total_imports,
            "total_exports": total_exports,
            "total_jni_functions": total_jni,
            "total_security_issues": total_issues,
            "architectures": list(set(lib.architecture.value for lib in self.libraries.values())),
        }

    def find_function_xrefs(self, func_name: str) -> List[Dict[str, Any]]:
        """查找函数交叉引用

        Args:
            func_name: 函数名

        Returns:
            引用列表
        """
        xrefs = []

        for lib_key, lib in self.libraries.items():
            for caller_name, caller_func in lib.functions.items():
                if func_name in caller_func.called_functions:
                    xrefs.append(
                        {
                            "library": lib_key,
                            "caller": caller_name,
                            "callee": func_name,
                            "caller_address": caller_func.address,
                        }
                    )

        return xrefs

    def extract_crypto_usage(self) -> Dict[str, List[Dict[str, Any]]]:
        """提取加密使用情况

        Returns:
            加密使用信息
        """
        crypto_usage = defaultdict(list)

        for lib_key, lib in self.libraries.items():
            for issue in lib.security_issues:
                if issue["type"] == "crypto_usage":
                    crypto_usage[issue["algorithm"]].append(
                        {
                            "library": lib_key,
                            "context": issue.get("string", ""),
                            "severity": issue["severity"],
                        }
                    )

        return dict(crypto_usage)
