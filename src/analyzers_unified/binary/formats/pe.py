#!/usr/bin/env python3

"""
PE 二进制格式分析器

此模块实现了对 Windows PE 格式二进制文件的分析功能。
"""

import logging
import os
from typing import Any, Dict, List, Optional


# 配置日志
logger = logging.getLogger("binary_analysis.pe")


class PEAnalyzer:
    """PE 格式分析器"""

    def __init__(self) -> None:
        """初始化 PE 分析器"""
        # 尝试导入 pefile
        try:
            import pefile

            self.pefile_available = True
        except ImportError:
            logger.warning("未安装 pefile 库，部分功能将不可用")
            self.pefile_available = False

    def can_analyze(self, file_path: str) -> bool:
        """检查是否能分析给定的文件"""
        if not os.path.exists(file_path):
            return False

        try:
            with open(file_path, "rb") as f:
                header = f.read(2)
                return header == b"MZ"
        except Exception:
            return False

    def analyze(self, file_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
        """分析 PE 文件"""
        if not os.path.exists(file_path):
            return {"error": "文件不存在"}

        if not self.can_analyze(file_path):
            return {"error": "不是有效的 PE 文件"}

        result = {"file_info": self._get_file_info(file_path), "analysis_results": {}}

        # 根据选项执行分析
        if options and "plugins" in options:
            for plugin in options["plugins"]:
                if plugin == "basic_info":
                    # 基本信息已经在 file_info 中
                    pass
                elif plugin == "sections":
                    result["analysis_results"]["sections"] = self._analyze_sections(file_path)
                elif plugin == "imports_exports":
                    result["analysis_results"]["imports"] = self._analyze_imports(file_path)
                    result["analysis_results"]["exports"] = self._analyze_exports(file_path)
                elif plugin == "resources":
                    result["analysis_results"]["resources"] = self._analyze_resources(file_path)
                elif plugin == "strings":
                    result["analysis_results"]["strings"] = self._analyze_strings(file_path)
                elif plugin == "security_checks":
                    result["analysis_results"]["security"] = self._analyze_security(file_path)

        return result

    def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """获取文件基本信息"""
        info = {
            "filename": os.path.basename(file_path),
            "file_size": os.path.getsize(file_path),
            "file_type": "PE",
            "arch": "未知",
        }

        # 如果 pefile 可用，提取更多信息
        if self.pefile_available:
            try:
                import pefile

                pe = pefile.PE(file_path)

                # 判断架构
                if pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_I386"]:
                    info["arch"] = "x86"
                elif pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_AMD64"]:
                    info["arch"] = "x86_64"
                elif pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_ARM"]:
                    info["arch"] = "ARM"
                elif pe.FILE_HEADER.Machine == pefile.MACHINE_TYPE["IMAGE_FILE_MACHINE_ARM64"]:
                    info["arch"] = "ARM64"

                # 判断类型
                if pe.is_dll():
                    info["pe_type"] = "DLL"
                elif pe.is_exe():
                    info["pe_type"] = "EXE"
                elif pe.is_driver():
                    info["pe_type"] = "SYS"

                # 获取编译时间
                if hasattr(pe, "FILE_HEADER") and hasattr(pe.FILE_HEADER, "TimeDateStamp"):
                    info["compile_time"] = pe.FILE_HEADER.TimeDateStamp

                # 获取入口点
                if hasattr(pe, "OPTIONAL_HEADER") and hasattr(
                    pe.OPTIONAL_HEADER, "AddressOfEntryPoint"
                ):
                    info["entry_point"] = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            except Exception as e:
                logger.error(f"使用 pefile 获取PE信息出错: {e!s}")

        return info

    def _analyze_sections(self, file_path: str) -> List[Dict[str, Any]]:
        """分析节信息"""
        sections = []

        if self.pefile_available:
            try:
                import pefile

                pe = pefile.PE(file_path)

                for section in pe.sections:
                    section_name = section.Name.rstrip(b"\x00").decode("utf-8", errors="ignore")
                    section_info = {
                        "name": section_name,
                        "virtual_address": section.VirtualAddress,
                        "virtual_size": section.Misc_VirtualSize,
                        "raw_size": section.SizeOfRawData,
                        "characteristics": section.Characteristics,
                        "entropy": section.get_entropy(),
                    }

                    # 计算权限
                    perms = ""
                    if section.Characteristics & 0x20000000:
                        perms += "r"
                    if section.Characteristics & 0x40000000:
                        perms += "w"
                    if section.Characteristics & 0x20000000:
                        perms += "x"
                    section_info["permissions"] = perms

                    sections.append(section_info)
            except Exception as e:
                logger.error(f"分析节信息出错: {e!s}")

        return sections

    def _analyze_imports(self, file_path: str) -> List[Dict[str, Any]]:
        """分析导入表"""
        imports = []

        if self.pefile_available:
            try:
                import pefile

                pe = pefile.PE(file_path)

                if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                    for entry in pe.DIRECTORY_ENTRY_IMPORT:
                        dll_name = entry.dll.decode("utf-8", errors="ignore")

                        for imp in entry.imports:
                            func_name = "未知"
                            if imp.name:
                                func_name = imp.name.decode("utf-8", errors="ignore")
                            elif imp.ordinal:
                                func_name = f"Ordinal_{imp.ordinal}"

                            imports.append(
                                {"dll": dll_name, "function": func_name, "address": imp.address}
                            )
            except Exception as e:
                logger.error(f"分析导入表出错: {e!s}")

        return imports

    def _analyze_exports(self, file_path: str) -> List[Dict[str, Any]]:
        """分析导出表"""
        exports = []

        if self.pefile_available:
            try:
                import pefile

                pe = pefile.PE(file_path)

                if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                        func_name = "未知"
                        if exp.name:
                            func_name = exp.name.decode("utf-8", errors="ignore")

                        exports.append(
                            {"name": func_name, "address": exp.address, "ordinal": exp.ordinal}
                        )
            except Exception as e:
                logger.error(f"分析导出表出错: {e!s}")

        return exports

    def _analyze_resources(self, file_path: str) -> List[Dict[str, Any]]:
        """分析资源"""
        resources = []

        if self.pefile_available:
            try:
                import pefile

                pe = pefile.PE(file_path)

                if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                    for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                        type_id = resource_type.id

                        # 获取资源类型名称
                        if resource_type.id in pefile.RESOURCE_TYPE:
                            type_name = pefile.RESOURCE_TYPE[resource_type.id]
                        else:
                            type_name = str(resource_type.id)

                        for resource_id in resource_type.directory.entries:
                            # 获取资源 ID 或名称
                            if resource_id.name:
                                res_id = resource_id.name.decode("utf-8", errors="ignore")
                            else:
                                res_id = str(resource_id.id)

                            resources.append({"type": type_name, "id": res_id})
            except Exception as e:
                logger.error(f"分析资源出错: {e!s}")

        return resources

    def _analyze_strings(self, file_path: str) -> List[Dict[str, Any]]:
        """分析字符串"""
        strings = []

        try:
            import subprocess

            # 使用 strings 命令提取字符串
            result = subprocess.run(
                ["strings", "-n", "8", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    # 过滤有意义的字符串
                    if line and len(line) >= 8:
                        # 尝试分类字符串
                        category = "unclassified"
                        if line.startswith("http://") or line.startswith("https://"):
                            category = "url"
                        elif "@" in line and "." in line:
                            category = "email"
                        elif line.startswith("SELECT ") or line.startswith("INSERT "):
                            category = "sql"

                        strings.append({"value": line, "category": category})
        except Exception as e:
            logger.error(f"提取字符串出错: {e!s}")

        return strings

    def _analyze_security(self, file_path: str) -> List[Dict[str, Any]]:
        """分析安全特性"""
        findings = []

        if self.pefile_available:
            try:
                import pefile

                pe = pefile.PE(file_path)

                # 检查 ASLR
                if hasattr(pe, "OPTIONAL_HEADER") and hasattr(
                    pe.OPTIONAL_HEADER, "DllCharacteristics"
                ):
                    if (
                        pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040
                    ):  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                        findings.append(
                            {"description": "启用了 ASLR (地址空间布局随机化)", "severity": "info"}
                        )
                    else:
                        findings.append(
                            {
                                "description": "未启用 ASLR (地址空间布局随机化)",
                                "severity": "medium",
                            }
                        )

                # 检查 DEP/NX
                if hasattr(pe, "OPTIONAL_HEADER") and hasattr(
                    pe.OPTIONAL_HEADER, "DllCharacteristics"
                ):
                    if (
                        pe.OPTIONAL_HEADER.DllCharacteristics & 0x0100
                    ):  # IMAGE_DLLCHARACTERISTICS_NX_COMPAT
                        findings.append(
                            {"description": "启用了 DEP/NX (数据执行保护)", "severity": "info"}
                        )
                    else:
                        findings.append(
                            {"description": "未启用 DEP/NX (数据执行保护)", "severity": "medium"}
                        )

                # 检查 SafeSEH
                if hasattr(pe, "OPTIONAL_HEADER") and hasattr(
                    pe.OPTIONAL_HEADER, "DllCharacteristics"
                ):
                    if (
                        pe.OPTIONAL_HEADER.DllCharacteristics & 0x0400
                    ):  # IMAGE_DLLCHARACTERISTICS_NO_SEH
                        findings.append(
                            {
                                "description": "启用了 SafeSEH (结构化异常处理保护)",
                                "severity": "info",
                            }
                        )

                # 检查 Control Flow Guard (CFG)
                if hasattr(pe, "OPTIONAL_HEADER") and hasattr(
                    pe.OPTIONAL_HEADER, "DllCharacteristics"
                ):
                    if (
                        pe.OPTIONAL_HEADER.DllCharacteristics & 0x4000
                    ):  # IMAGE_DLLCHARACTERISTICS_GUARD_CF
                        findings.append(
                            {"description": "启用了 Control Flow Guard (CFG)", "severity": "info"}
                        )
            except Exception as e:
                logger.error(f"分析安全特性出错: {e!s}")

        return findings

    def get_available_plugins(self) -> List[str]:
        """获取可用插件列表"""
        return [
            "basic_info",
            "sections",
            "imports_exports",
            "resources",
            "strings",
            "security_checks",
        ]
