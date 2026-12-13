#!/usr/bin/env python3

"""
集成管理器

此模块协调各种第三方工具的使用，提供统一的分析接口，支持所有二进制格式。
"""

import logging
import os
import sys
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("binary_analysis.integration")

# 导入分析器
try:
    from .ghidra_integration import (
        ARMAnalysisPlugin,
        GhidraAnalyzer,
        MachOAnalysisPlugin,
        SecurityAnalysisPlugin,
    )

    GHIDRA_AVAILABLE = True
except ImportError:
    logger.warning("无法导入 Ghidra 集成模块")
    GHIDRA_AVAILABLE = False

try:
    from .mobsf_integration import (
        AndroidAnalysisPlugin,
        IOSAnalysisPlugin,
        MobSFAnalyzer,
        SecurityScanPlugin,
    )

    MOBSF_AVAILABLE = True
except ImportError:
    logger.warning("无法导入 MobSF 集成模块")
    MOBSF_AVAILABLE = False


class IntegrationManager:
    """
    集成管理器，协调各种第三方工具的使用
    提供统一的分析接口，支持所有二进制格式
    """

    def __init__(self) -> None:
        """初始化集成管理器"""
        # 初始化各种分析器
        self.analyzers = {}
        self._init_analyzers()

    def _init_analyzers(self) -> None:
        """初始化各种分析器"""
        # Ghidra 分析器
        if GHIDRA_AVAILABLE:
            self.analyzers["ghidra"] = GhidraAnalyzer()
            self.analyzers["security_analysis"] = SecurityAnalysisPlugin()
            self.analyzers["macho_analysis"] = MachOAnalysisPlugin()
            self.analyzers["arm_analysis"] = ARMAnalysisPlugin()

        # MobSF 分析器
        if MOBSF_AVAILABLE:
            self.analyzers["mobsf"] = MobSFAnalyzer()
            self.analyzers["security_scan"] = SecurityScanPlugin()
            self.analyzers["android_analysis"] = AndroidAnalysisPlugin()
            self.analyzers["ios_analysis"] = IOSAnalysisPlugin()

    def analyze_binary(
        self, file_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析二进制文件，支持所有主要二进制格式

        Args:
            file_path: 二进制文件路径
            options: 分析选项，包括：
                - analyze_type: 分析类型 (basic, deep, security)
                - tools: 要使用的工具列表 (ghidra, mobsf, all)
                - specific_analyzers: 要使用的特定分析器名称列表

        Returns:
            分析结果字典
        """
        if not os.path.exists(file_path):
            return {"error": "文件不存在"}

        # 处理默认选项
        if options is None:
            options = {}

        analyze_type = options.get("analyze_type", "basic")
        tools = options.get("tools", ["all"])
        specific_analyzers = options.get("specific_analyzers", [])

        # 如果指定了 'all'，则使用所有可用工具
        if "all" in tools:
            tools = ["ghidra", "mobsf"]

        # 检测文件类型
        file_type = self._detect_file_type(file_path)
        logger.info(f"检测到文件类型: {file_type}")

        # 选择合适的分析器
        selected_analyzers = self._select_analyzers(file_type, tools, specific_analyzers, file_path)

        # 如果没有找到合适的分析器，返回错误
        if not selected_analyzers:
            return {"error": f"未找到适用于 {file_type} 文件的分析器"}

        # 执行分析
        results = {}

        for analyzer_name, analyzer in selected_analyzers.items():
            logger.info(f"使用 {analyzer_name} 分析 {file_path}")

            try:
                # 构建分析选项
                analyzer_options = options.copy()

                # 根据分析类型调整选项
                if analyze_type == "deep":
                    analyzer_options["timeout"] = 600  # 长时间分析
                    analyzer_options["analyze_all"] = True
                elif analyze_type == "security":
                    analyzer_options["check_security"] = True

                # 执行分析
                result = analyzer.analyze(file_path, analyzer_options)
                results[analyzer_name] = result
            except Exception as e:
                logger.error(f"{analyzer_name} 分析出错: {e!s}")
                results[analyzer_name] = {"error": str(e)}

        # 合并结果
        merged_result = self._merge_results(file_type, results)
        merged_result["file_type"] = file_type
        merged_result["file_path"] = file_path
        merged_result["file_size"] = os.path.getsize(file_path)

        return merged_result

    def _detect_file_type(self, file_path: str) -> str:
        """
        检测文件类型

        Args:
            file_path: 文件路径

        Returns:
            文件类型 (elf, pe, apk, ipa, macho, unknown)
        """
        # 基于文件扩展名进行初步判断
        ext = os.path.splitext(file_path)[1].lower()
        if ext == ".apk":
            return "apk"
        if ext == ".ipa":
            return "ipa"
        if ext == ".exe" or ext == ".dll" or ext == ".sys":
            return "pe"
        if ext == ".so" or ext == ".elf":
            return "elf"

        # 基于文件头进行更精确的检测
        try:
            with open(file_path, "rb") as f:
                header = f.read(16)  # 读取前16字节

                # ELF 格式 (Linux, Android)
                if header.startswith(b"\x7fELF"):
                    return "elf"

                # PE 格式 (Windows)
                if header.startswith(b"MZ"):
                    return "pe"

                # Mach-O 格式 (macOS, iOS)
                if (
                    header.startswith(b"\xfe\xed\xfa\xce")
                    or header.startswith(b"\xfe\xed\xfa\xcf")
                    or header.startswith(b"\xce\xfa\xed\xfe")
                    or header.startswith(b"\xcf\xfa\xed\xfe")
                    or header.startswith(b"\xca\xfe\xba\xbe")
                ):
                    return "macho"

                # ZIP 格式 (可能是 APK)
                if header.startswith(b"PK\x03\x04"):
                    # 进一步检查是否为 APK
                    try:
                        import zipfile

                        with zipfile.ZipFile(file_path, "r") as z:
                            if "AndroidManifest.xml" in z.namelist():
                                return "apk"
                            if "META-INF/MANIFEST.MF" in z.namelist() and any(
                                "Payload/" in name for name in z.namelist()
                            ):
                                return "ipa"
                    except Exception:
                        pass
        except Exception as e:
            logger.error(f"检测文件类型出错: {e!s}")

        # 无法识别的文件类型
        return "unknown"

    def _is_arm_binary(self, file_path: str) -> bool:
        """
        检查ELF二进制文件是否为ARM架构

        Args:
            file_path: 文件路径

        Returns:
            是否为ARM架构
        """
        try:
            # 使用readelf检查架构
            import subprocess

            result = subprocess.run(
                ["readelf", "-h", file_path], capture_output=True, text=True, check=False
            )

            if result.returncode == 0:
                return "ARM" in result.stdout

            # 如果readelf不可用，尝试直接读取ELF头
            with open(file_path, "rb") as f:
                # 跳过e_ident (16字节)
                f.seek(16)
                # 读取e_machine (2字节)
                e_machine = int.from_bytes(f.read(2), byteorder="little")
                # ARM架构的e_machine值为40 (0x28)，ARM64为183 (0xB7)
                return e_machine in [40, 183]
        except Exception as e:
            logger.error(f"检查ARM架构出错: {e!s}")
            return False

    def _select_analyzers(
        self, file_type: str, tools: List[str], specific_analyzers: List[str], file_path: str
    ) -> Dict[str, Any]:
        """
        选择合适的分析器

        Args:
            file_type: 文件类型
            tools: 要使用的工具列表
            specific_analyzers: 要使用的特定分析器名称列表
            file_path: 文件路径

        Returns:
            分析器字典 {分析器名称: 分析器实例}
        """
        selected = {}

        # 如果指定了特定分析器，直接使用
        if specific_analyzers:
            for analyzer_name in specific_analyzers:
                if analyzer_name in self.analyzers:
                    selected[analyzer_name] = self.analyzers[analyzer_name]
            return selected

        # 根据文件类型和工具选择合适的分析器
        if file_type == "apk":
            if "mobsf" in tools and MOBSF_AVAILABLE:
                selected["mobsf"] = self.analyzers["mobsf"]
                selected["android_analysis"] = self.analyzers["android_analysis"]
                selected["security_scan"] = self.analyzers["security_scan"]
            if "ghidra" in tools and GHIDRA_AVAILABLE:
                selected["ghidra"] = self.analyzers["ghidra"]

        elif file_type == "ipa":
            if "mobsf" in tools and MOBSF_AVAILABLE:
                selected["mobsf"] = self.analyzers["mobsf"]
                selected["ios_analysis"] = self.analyzers["ios_analysis"]
                selected["security_scan"] = self.analyzers["security_scan"]
            if "ghidra" in tools and GHIDRA_AVAILABLE:
                selected["ghidra"] = self.analyzers["ghidra"]

        elif file_type == "elf":
            if "ghidra" in tools and GHIDRA_AVAILABLE:
                selected["ghidra"] = self.analyzers["ghidra"]
                selected["security_analysis"] = self.analyzers["security_analysis"]

                # 检查是否为 ARM 架构
                if self._is_arm_binary(file_path):
                    selected["arm_analysis"] = self.analyzers["arm_analysis"]

        elif file_type == "pe":
            if "ghidra" in tools and GHIDRA_AVAILABLE:
                selected["ghidra"] = self.analyzers["ghidra"]
                selected["security_analysis"] = self.analyzers["security_analysis"]

        elif file_type == "macho":
            if "ghidra" in tools and GHIDRA_AVAILABLE:
                selected["ghidra"] = self.analyzers["ghidra"]
                selected["macho_analysis"] = self.analyzers["macho_analysis"]
                selected["security_analysis"] = self.analyzers["security_analysis"]

                # 检查是否为 ARM 架构
                if self._is_arm_binary(file_path):
                    selected["arm_analysis"] = self.analyzers["arm_analysis"]

        return selected

    def _merge_results(self, file_type: str, results: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        """
        合并多个分析器的结果

        Args:
            file_type: 文件类型
            results: 各分析器的结果

        Returns:
            合并后的结果
        """
        merged = {"file_info": {}, "analysis_results": {}, "vulnerabilities": [], "summary": {}}

        # 合并基本信息
        for analyzer_name, result in results.items():
            # 跳过出错的分析结果
            if "error" in result:
                merged["errors"] = merged.get("errors", {})
                merged["errors"][analyzer_name] = result["error"]
                continue

            # 合并文件信息
            if "file_info" in result:
                merged["file_info"].update(result["file_info"])

            # 合并漏洞信息
            if "vulnerabilities" in result:
                merged["vulnerabilities"].extend(result["vulnerabilities"])

            # 合并分析结果
            if "analysis_results" in result:
                for key, value in result["analysis_results"].items():
                    if key in merged["analysis_results"]:
                        # 如果是列表，则合并
                        if isinstance(value, list) and isinstance(
                            merged["analysis_results"][key], list
                        ):
                            merged["analysis_results"][key].extend(value)
                        # 如果是字典，则深度合并
                        elif isinstance(value, dict) and isinstance(
                            merged["analysis_results"][key], dict
                        ):
                            merged["analysis_results"][key].update(value)
                        # 否则，覆盖
                        else:
                            merged["analysis_results"][key] = value
                    else:
                        merged["analysis_results"][key] = value

            # 直接添加特定于分析器的结果
            if analyzer_name == "android_analysis" and "android_info" in result:
                merged["android_info"] = result["android_info"]
            elif analyzer_name == "ios_analysis" and "ios_info" in result:
                merged["ios_info"] = result["ios_info"]
            elif analyzer_name == "macho_analysis" and "macho_info" in result:
                merged["macho_info"] = result["macho_info"]
            elif analyzer_name == "arm_analysis" and "arm_info" in result:
                merged["arm_info"] = result["arm_info"]

        # 生成摘要信息
        if file_type == "apk":
            self._generate_apk_summary(merged)
        elif file_type == "elf":
            self._generate_elf_summary(merged)
        elif file_type == "pe":
            self._generate_pe_summary(merged)
        elif file_type == "macho":
            self._generate_macho_summary(merged)
        elif file_type == "ipa":
            self._generate_ipa_summary(merged)

        return merged

    def _generate_apk_summary(self, result: Dict[str, Any]) -> None:
        """
        生成 APK 分析摘要

        Args:
            result: 分析结果
        """
        summary = {
            "app_name": result.get("file_info", {}).get("name", "未知"),
            "package_name": result.get("file_info", {}).get("package_name", "未知"),
            "version": result.get("file_info", {}).get("version", "未知"),
            "min_sdk": result.get("file_info", {}).get("min_sdk", "未知"),
            "target_sdk": result.get("file_info", {}).get("target_sdk", "未知"),
            "security_score": result.get("security_score", 0),
            "total_vulnerabilities": len(result.get("vulnerabilities", [])),
            "dangerous_permissions": 0,
            "components": {"activities": 0, "services": 0, "receivers": 0, "providers": 0},
        }

        # 计算危险权限数量
        for perm in result.get("permissions", []):
            if perm.get("severity") == "high":
                summary["dangerous_permissions"] += 1

        # 计算组件数量
        if "android_info" in result and "components" in result["android_info"]:
            components = result["android_info"]["components"]
            summary["components"]["activities"] = len(components.get("activities", []))
            summary["components"]["services"] = len(components.get("services", []))
            summary["components"]["receivers"] = len(components.get("receivers", []))
            summary["components"]["providers"] = len(components.get("providers", []))

        result["summary"] = summary

    def _generate_elf_summary(self, result: Dict[str, Any]) -> None:
        """
        生成 ELF 分析摘要

        Args:
            result: 分析结果
        """
        summary = {
            "arch": result.get("file_info", {}).get("arch", "未知"),
            "entry_point": result.get("file_info", {}).get("entry_point", "0x0"),
            "security_features": {},
            "total_functions": 0,
            "total_vulnerabilities": len(result.get("vulnerabilities", [])),
            "is_stripped": result.get("file_info", {}).get("stripped", False),
            "sections": 0,
            "is_arm": "arm_info" in result,
        }

        # 获取安全特性
        if "analysis_results" in result and "security" in result["analysis_results"]:
            security = result["analysis_results"]["security"]
            if "security_features" in security:
                summary["security_features"] = security["security_features"]

        # 获取函数和节数量
        if "analysis_results" in result:
            if "functions" in result["analysis_results"]:
                summary["total_functions"] = len(result["analysis_results"]["functions"])
            if "sections" in result["analysis_results"]:
                summary["sections"] = len(result["analysis_results"]["sections"])

        result["summary"] = summary

    def _generate_pe_summary(self, result: Dict[str, Any]) -> None:
        """
        生成 PE 分析摘要

        Args:
            result: 分析结果
        """
        summary = {
            "arch": result.get("file_info", {}).get("arch", "未知"),
            "pe_type": result.get("file_info", {}).get("pe_type", "未知"),
            "entry_point": result.get("file_info", {}).get("entry_point", "0x0"),
            "compile_time": result.get("file_info", {}).get("compile_time", "未知"),
            "security_features": {},
            "total_functions": 0,
            "total_vulnerabilities": len(result.get("vulnerabilities", [])),
            "sections": 0,
            "imports": 0,
            "exports": 0,
        }

        # 获取安全特性
        if "analysis_results" in result and "security" in result["analysis_results"]:
            security = result["analysis_results"]["security"]
            if "security_features" in security:
                summary["security_features"] = security["security_features"]

        # 获取函数、节、导入和导出数量
        if "analysis_results" in result:
            if "functions" in result["analysis_results"]:
                summary["total_functions"] = len(result["analysis_results"]["functions"])
            if "sections" in result["analysis_results"]:
                summary["sections"] = len(result["analysis_results"]["sections"])
            if "imports" in result["analysis_results"]:
                summary["imports"] = len(result["analysis_results"]["imports"])
            if "exports" in result["analysis_results"]:
                summary["exports"] = len(result["analysis_results"]["exports"])

        result["summary"] = summary

    def _generate_macho_summary(self, result: Dict[str, Any]) -> None:
        """
        生成 Mach-O 分析摘要

        Args:
            result: 分析结果
        """
        summary = {
            "arch": result.get("file_info", {}).get("arch", "未知"),
            "entry_point": result.get("file_info", {}).get("entry_point", "0x0"),
            "security_features": {},
            "total_functions": 0,
            "total_vulnerabilities": len(result.get("vulnerabilities", [])),
            "segments": 0,
            "is_arm": "arm_info" in result,
            "has_objective_c": False,
        }

        # 获取安全特性
        if "analysis_results" in result and "security" in result["analysis_results"]:
            security = result["analysis_results"]["security"]
            if "security_features" in security:
                summary["security_features"] = security["security_features"]

        # 获取函数和节数量
        if "analysis_results" in result:
            if "functions" in result["analysis_results"]:
                summary["total_functions"] = len(result["analysis_results"]["functions"])

        # 检查是否有Objective-C信息
        if "macho_info" in result and "objective_c_info" in result["macho_info"]:
            obj_c_info = result["macho_info"]["objective_c_info"]
            summary["has_objective_c"] = len(obj_c_info.get("classes", [])) > 0

            # 获取段数量
            if "segments" in result["macho_info"]:
                summary["segments"] = len(result["macho_info"]["segments"])

        result["summary"] = summary

    def _generate_ipa_summary(self, result: Dict[str, Any]) -> None:
        """
        生成 IPA 分析摘要

        Args:
            result: 分析结果
        """
        summary = {
            "app_name": result.get("file_info", {}).get("name", "未知"),
            "bundle_id": result.get("file_info", {}).get("bundle_id", "未知"),
            "version": result.get("file_info", {}).get("version", "未知"),
            "min_os_version": result.get("file_info", {}).get("min_os_version", "未知"),
            "security_score": result.get("security_score", 0),
            "total_vulnerabilities": len(result.get("vulnerabilities", [])),
            "frameworks": 0,
            "app_transport_security": False,
            "is_encrypted": False,
        }

        # 获取iOS特定信息
        if "ios_info" in result:
            ios_info = result["ios_info"]

            # 获取框架数量
            if "frameworks" in ios_info:
                summary["frameworks"] = len(ios_info["frameworks"])

            # 检查ATS配置
            if "app_transport_security" in ios_info:
                ats = ios_info["app_transport_security"]
                summary["app_transport_security"] = ats.get("enabled", False)

            # 检查二进制加密
            if "binary_info" in ios_info:
                binary_info = ios_info["binary_info"]
                summary["is_encrypted"] = binary_info.get("is_encrypted", False)

        result["summary"] = summary
