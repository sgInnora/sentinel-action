#!/usr/bin/env python3

"""
ELF 二进制格式分析器

此模块实现了对 Linux ELF 格式二进制文件的分析功能。
"""

import logging
import os
import subprocess
from typing import Any, Dict, List, Optional


# 配置日志
logger = logging.getLogger("binary_analysis.elf")


class ELFAnalyzer:
    """ELF 格式分析器"""

    def __init__(self) -> None:
        """初始化 ELF 分析器"""
        self.readelf_path = self._find_readelf()
        self.objdump_path = self._find_objdump()

    def _find_readelf(self) -> str:
        """查找 readelf 工具的路径"""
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

        return "readelf"

    def _find_objdump(self) -> str:
        """查找 objdump 工具的路径"""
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

        return "objdump"

    def can_analyze(self, file_path: str) -> bool:
        """检查是否能分析给定的文件"""
        try:
            with open(file_path, "rb") as f:
                magic = f.read(4)
                return magic == b"\x7fELF"
        except Exception:
            return False

    def analyze(self, file_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """分析 ELF 文件"""
        if not os.path.exists(file_path):
            return {"error": "文件不存在"}

        if not self.can_analyze(file_path):
            return {"error": "不是有效的 ELF 文件"}

        result = {"file_info": self._get_file_info(file_path), "analysis_results": {}}

        # 根据选项执行分析
        if options and "plugins" in options:
            for plugin in options["plugins"]:
                if plugin == "basic_info":
                    # 基本信息已经在 file_info 中
                    pass
                elif plugin == "sections":
                    result["analysis_results"]["sections"] = self._analyze_sections(file_path)
                elif plugin == "symbols":
                    result["analysis_results"]["symbols"] = self._analyze_symbols(file_path)
                elif plugin == "strings":
                    result["analysis_results"]["strings"] = self._analyze_strings(file_path)
                elif plugin == "security_checks":
                    result["analysis_results"]["security"] = self._analyze_security(file_path)
                elif plugin == "behavior_analysis":
                    result["analysis_results"]["behavior"] = self._analyze_behavior(file_path)

        return result

    def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """获取文件基本信息"""
        info = {
            "filename": os.path.basename(file_path),
            "file_size": os.path.getsize(file_path),
            "file_type": "ELF",
            "arch": "未知",
        }

        try:
            # 运行 readelf -h 获取头信息
            result = subprocess.run(
                [self.readelf_path, "-h", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode == 0:
                output = result.stdout

                # 提取架构信息
                if "Machine:" in output:
                    if "X86-64" in output:
                        info["arch"] = "x86_64"
                    elif "Intel 80386" in output:
                        info["arch"] = "x86"
                    elif "ARM" in output:
                        info["arch"] = "ARM"
                    elif "AArch64" in output:
                        info["arch"] = "ARM64"

                # 提取类型信息
                if "Type:" in output:
                    if "EXEC" in output:
                        info["elf_type"] = "可执行文件"
                    elif "DYN" in output:
                        info["elf_type"] = "动态链接库"
                    elif "REL" in output:
                        info["elf_type"] = "可重定位文件"
        except Exception as e:
            logger.error(f"获取ELF信息出错: {e!s}")

        return info

    def _analyze_sections(self, file_path: str) -> List[Dict[str, Any]]:
        """分析段信息"""
        sections = []

        try:
            # 运行 readelf -S 获取段表
            result = subprocess.run(
                [self.readelf_path, "-S", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode == 0:
                lines = result.stdout.splitlines()
                in_section_table = False

                for line in lines:
                    if line.strip().startswith("["):
                        in_section_table = True
                        parts = line.split()
                        if len(parts) >= 7:
                            section = {
                                "name": parts[1],
                                "type": parts[2],
                                "address": parts[3],
                                "size": parts[5],
                            }
                            sections.append(section)
        except Exception as e:
            logger.error(f"分析段信息出错: {e!s}")

        return sections

    def _analyze_symbols(self, file_path: str) -> List[Dict[str, Any]]:
        """分析符号表"""
        symbols = []

        try:
            # 运行 readelf -s 获取符号表
            result = subprocess.run(
                [self.readelf_path, "-s", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode == 0:
                lines = result.stdout.splitlines()
                in_symbol_table = False

                for line in lines:
                    if "Symbol table" in line:
                        in_symbol_table = True
                        continue

                    if in_symbol_table and line.strip() and not line.startswith("Num:"):
                        parts = line.split()
                        if len(parts) >= 8:
                            symbol = {
                                "name": parts[-1],
                                "address": parts[1],
                                "size": parts[2],
                                "type": parts[3],
                                "binding": parts[4],
                            }
                            symbols.append(symbol)
        except Exception as e:
            logger.error(f"分析符号表出错: {e!s}")

        return symbols

    def _analyze_strings(self, file_path: str) -> List[Dict[str, Any]]:
        """分析字符串"""
        strings = []

        try:
            # 运行 strings 命令提取字符串
            result = subprocess.run(
                ["strings", "-n", "8", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode == 0:
                for string in result.stdout.splitlines():
                    strings.append({"value": string})
        except Exception as e:
            logger.error(f"提取字符串出错: {e!s}")

        return strings

    def _analyze_security(self, file_path: str) -> List[Dict[str, Any]]:
        """分析安全特性"""
        findings = []

        try:
            # 运行 readelf -l 获取程序头信息
            result = subprocess.run(
                [self.readelf_path, "-l", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode == 0:
                output = result.stdout

                # 检查 NX 保护 (堆栈不可执行)
                if "GNU_STACK" in output and "RWE" not in output:
                    findings.append(
                        {"description": "启用了 NX 保护 (堆栈不可执行)", "severity": "info"}
                    )
                elif "GNU_STACK" in output and "RWE" in output:
                    findings.append(
                        {"description": "未启用 NX 保护 (堆栈可执行)", "severity": "high"}
                    )
        except Exception as e:
            logger.error(f"分析安全特性出错: {e!s}")

        return findings

    def _analyze_behavior(self, file_path: str) -> List[Dict[str, Any]]:
        """分析行为特征"""
        findings = []

        try:
            # 运行 strings 提取字符串
            result = subprocess.run(
                ["strings", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode == 0:
                output = result.stdout

                # 检查潜在的敏感行为
                if "system(" in output:
                    findings.append(
                        {"description": "可能使用系统命令执行功能", "severity": "medium"}
                    )

                if "/proc/" in output:
                    findings.append(
                        {
                            "description": "访问 procfs，可能用于系统信息收集或反调试",
                            "severity": "low",
                        }
                    )

                if "socket" in output:
                    findings.append({"description": "可能使用网络功能", "severity": "low"})
        except Exception as e:
            logger.error(f"分析行为特征出错: {e!s}")

        return findings

    def get_available_plugins(self) -> List[str]:
        """获取可用插件列表"""
        return [
            "basic_info",
            "sections",
            "symbols",
            "strings",
            "security_checks",
            "behavior_analysis",
        ]
