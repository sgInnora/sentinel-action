#!/usr/bin/env python3
"""
Mach-O解析器

负责解析Mach-O格式的二进制文件，提取架构信息和安全特性。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import logging
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


# 配置日志
logger = logging.getLogger(__name__)


class MachOParser:
    """Mach-O文件解析器，分析iOS二进制文件结构和特性"""

    def __init__(self) -> None:
        """初始化Mach-O解析器"""
        pass

    def parse(self, binary_path: Any) -> Any:
        """
        解析Mach-O二进制文件

        参数:
            binary_path (str): 二进制文件路径

        返回:
            dict: 解析结果
        """
        if not os.path.exists(binary_path):
            logger.warning(f"二进制文件不存在: {binary_path}")
            return {}

        logger.info(f"解析Mach-O文件: {binary_path}")

        try:
            # 获取基本信息
            file_info = self._get_file_info(binary_path)

            # 获取文件类型
            file_type = self._get_file_type(binary_path)

            # 获取架构信息
            architectures = self.get_architectures(binary_path)

            # 获取加载命令
            load_commands = self._get_load_commands(binary_path)

            # 检查安全特性
            security_features = self.check_security_features(binary_path)

            # 获取动态库依赖
            libraries = self._get_dynamic_libraries(binary_path)

            # 整合结果
            result = {
                "file_info": file_info,
                "file_type": file_type,
                "architectures": architectures,
                "load_commands": load_commands,
                "security_features": security_features,
                "libraries": libraries,
            }

            return result

        except Exception as e:
            logger.error(f"解析Mach-O文件时出错: {e}")
            return {"error": str(e)}

    def _get_file_info(self, binary_path: Any) -> Any:
        """获取文件基本信息"""
        try:
            # 使用file命令获取文件信息
            cmd = ["file", binary_path]
            output = subprocess.check_output(cmd).decode("utf-8")

            # 获取文件大小
            size = os.path.getsize(binary_path)

            return {"path": binary_path, "size": size, "file_output": output.strip()}
        except Exception as e:
            logger.warning(f"获取文件信息时出错: {e}")
            return {}

    def _get_file_type(self, binary_path: Any) -> Any:
        """获取Mach-O文件类型"""
        try:
            # 使用otool获取文件类型
            cmd = ["otool", "-h", binary_path]
            output = subprocess.check_output(cmd).decode("utf-8")

            # 提取文件类型
            match = re.search(r"MH_MAGIC_64|MH_MAGIC", output)
            is_64bit = match and match.group(0) == "MH_MAGIC_64"

            # 提取文件类型
            file_type = ""
            match = re.search(r"filetype (\w+)", output)
            if match:
                file_type = match.group(1)

            return {"is_64bit": is_64bit, "file_type": file_type}
        except Exception as e:
            logger.warning(f"获取文件类型时出错: {e}")
            return {}

    def get_architectures(self, binary_path: Any) -> Any:
        """
        获取二进制文件支持的架构

        参数:
            binary_path (str): 二进制文件路径

        返回:
            list: 架构列表
        """
        if not os.path.exists(binary_path):
            logger.warning(f"二进制文件不存在: {binary_path}")
            return []

        try:
            # 使用lipo命令获取架构信息
            cmd = ["lipo", "-info", binary_path]
            output = subprocess.check_output(cmd).decode("utf-8")

            # 提取架构信息
            if "Non-fat" in output:
                # 单架构文件
                match = re.search(r"architecture: (\w+)", output)
                if match:
                    return [match.group(1)]
                return []
            # 胖二进制文件（多架构）
            match = re.search(r"are: (.+)$", output)
            if match:
                archs = match.group(1).strip().split(" ")
                return archs
            return []
        except Exception as e:
            logger.warning(f"获取架构信息时出错: {e}")
            return []

    def _get_load_commands(self, binary_path: Any) -> Any:
        """获取加载命令"""
        try:
            # 使用otool获取加载命令
            cmd = ["otool", "-l", binary_path]
            output = subprocess.check_output(cmd).decode("utf-8")

            # 解析加载命令
            load_commands = []
            current_cmd = {}
            cmd_name = None

            for line in output.splitlines():
                line = line.strip()

                # 检测新命令的开始
                if line.startswith("Load command"):
                    if cmd_name:
                        load_commands.append(current_cmd)
                        current_cmd = {}
                    cmd_name = None
                elif line.startswith("cmd "):
                    cmd_name = line.split(" ")[1]
                    current_cmd = {"cmd": cmd_name, "details": {}}
                elif cmd_name and ":" in line:
                    # 解析命令详情
                    parts = line.split(":", 1)
                    key = parts[0].strip()
                    value = parts[1].strip()
                    current_cmd["details"][key] = value

            # 添加最后一个命令
            if cmd_name:
                load_commands.append(current_cmd)

            return load_commands
        except Exception as e:
            logger.warning(f"获取加载命令时出错: {e}")
            return []

    def check_security_features(self, binary_path: Any) -> Any:
        """
        检查二进制文件的安全特性

        参数:
            binary_path (str): 二进制文件路径

        返回:
            dict: 安全特性检查结果
        """
        if not os.path.exists(binary_path):
            logger.warning(f"二进制文件不存在: {binary_path}")
            return {}

        logger.info(f"检查二进制文件安全特性: {binary_path}")

        result = {
            "pie": False,  # 位置无关可执行文件
            "arc": False,  # 自动引用计数
            "stack_canary": False,  # 栈保护
            "encrypted": False,  # 二进制加密
            "restricted": False,  # 限制段
            "allow_dyld": True,  # 允许动态加载
            "code_signature": False,  # 代码签名
        }

        try:
            # 使用otool获取头信息和段信息
            cmd = ["otool", "-h", binary_path]
            header_output = subprocess.check_output(cmd).decode("utf-8")

            cmd = ["otool", "-l", binary_path]
            load_output = subprocess.check_output(cmd).decode("utf-8")

            # 检查PIE（位置无关可执行文件）
            if "MH_PIE" in header_output:
                result["pie"] = True

            # 检查栈保护（stack canary）
            cmd = ["nm", "-m", binary_path]
            try:
                symbols_output = subprocess.check_output(cmd).decode("utf-8", errors="ignore")
                if "___stack_chk_guard" in symbols_output:
                    result["stack_canary"] = True
            except subprocess.CalledProcessError:
                # nm命令可能会因为某些原因失败，我们继续其他检查
                pass

            # 检查ARC（自动引用计数）
            if "_objc_release" in symbols_output or "_objc_autorelease" in symbols_output:
                result["arc"] = True

            # 检查二进制加密
            if "LC_ENCRYPTION_INFO" in load_output and "cryptid 1" in load_output:
                result["encrypted"] = True

            # 检查受限段
            if "__restrict" in load_output:
                result["restricted"] = True

            # 检查是否允许动态加载
            if "MH_NO_DYLD" in header_output:
                result["allow_dyld"] = False

            # 检查代码签名
            if "LC_CODE_SIGNATURE" in load_output:
                result["code_signature"] = True

            # 添加更多细节
            details = {}

            # 检查ASLR（地址空间布局随机化）
            details["aslr"] = result["pie"]

            # 检查防越狱
            cmd = ["strings", binary_path]
            strings_output = subprocess.check_output(cmd).decode("utf-8", errors="ignore")
            anti_jailbreak_patterns = [
                "jail",
                "jailbreak",
                "cydia",
                "/bin/bash",
                "/usr/sbin",
                "mobile_installation.plist",
            ]
            details["anti_jailbreak"] = any(
                pat in strings_output.lower() for pat in anti_jailbreak_patterns
            )

            # 检查混淆
            is_obfuscated = False
            unusual_section_names = []

            # 获取区段信息
            cmd = ["otool", "-l", binary_path]
            sections_output = subprocess.check_output(cmd).decode("utf-8")

            # 查找不寻常的区段名
            section_pattern = re.compile(r"segname\s+(\S+)\s+sectname\s+(\S+)")
            for match in section_pattern.finditer(sections_output):
                segment_name = match.group(1)
                section_name = match.group(2)

                # 检查非标准区段名
                if segment_name not in [
                    "__TEXT",
                    "__DATA",
                    "__OBJC",
                    "__LINKEDIT",
                ] and not segment_name.startswith("__"):
                    unusual_section_names.append(f"{segment_name}.{section_name}")
                    is_obfuscated = True

            details["obfuscation"] = {
                "is_obfuscated": is_obfuscated,
                "unusual_sections": unusual_section_names,
            }

            # 添加详细信息
            result["details"] = details

            return result

        except Exception as e:
            logger.error(f"检查安全特性时出错: {e}")
            return result

    def _get_dynamic_libraries(self, binary_path: Any) -> Any:
        """获取动态库依赖"""
        try:
            # 使用otool获取动态库信息
            cmd = ["otool", "-L", binary_path]
            output = subprocess.check_output(cmd).decode("utf-8")

            libraries = []
            for line in output.splitlines()[1:]:  # 跳过第一行（文件名）
                line = line.strip()
                if line:
                    parts = line.split(" ", 1)
                    lib_path = parts[0]
                    libraries.append(lib_path)

            return libraries
        except Exception as e:
            logger.warning(f"获取动态库依赖时出错: {e}")
            return []

    def extract_symbols(self, binary_path: Any) -> Any:
        """
        提取二进制文件的符号表

        参数:
            binary_path (str): 二进制文件路径

        返回:
            dict: 符号表信息
        """
        if not os.path.exists(binary_path):
            logger.warning(f"二进制文件不存在: {binary_path}")
            return {}

        logger.info(f"提取符号表: {binary_path}")

        try:
            # 使用nm命令提取符号
            cmd = ["nm", "-m", binary_path]
            try:
                output = subprocess.check_output(cmd).decode("utf-8", errors="ignore")
            except subprocess.CalledProcessError:
                logger.warning("无法提取符号表，可能是加密或剥离的二进制文件")
                return {"error": "无法提取符号表", "stripped": True}

            symbols = {
                "external": [],  # 外部符号
                "undefined": [],  # 未定义符号
                "common": [],  # 通用符号
                "local": [],  # 本地符号
            }

            # 解析输出
            for line in output.splitlines():
                line = line.strip()
                if not line:
                    continue

                # 解析符号类型
                if "(undefined)" in line:
                    category = "undefined"
                elif "(external)" in line:
                    category = "external"
                elif "(common)" in line:
                    category = "common"
                else:
                    category = "local"

                # 提取符号名
                parts = line.split(" ")
                symbol_name = parts[-1]

                symbols[category].append(symbol_name)

            # 计算统计信息
            stats = {
                "total": sum(len(symbols[category]) for category in symbols),
                "external_count": len(symbols["external"]),
                "undefined_count": len(symbols["undefined"]),
                "common_count": len(symbols["common"]),
                "local_count": len(symbols["local"]),
            }

            # 检查是否剥离了符号
            is_stripped = stats["total"] < 100  # 如果总符号数很少，可能是剥离了符号

            return {"symbols": symbols, "stats": stats, "stripped": is_stripped}

        except Exception as e:
            logger.error(f"提取符号表时出错: {e}")
            return {"error": str(e)}
