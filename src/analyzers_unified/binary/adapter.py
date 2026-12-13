#!/usr/bin/env python3

"""
二进制分析适配器

此模块将第三方工具集成到Innora-Sentinel的主分析流程中，
提供统一的接口来分析所有二进制格式文件。
"""

import json
import logging
import os
import sys
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("binary_analysis.adapter")

# 导入集成管理器
try:
    from .integrations.integration_manager import IntegrationManager

    INTEGRATION_AVAILABLE = True
except ImportError:
    try:
        # Try absolute import
        from binary_analysis.integrations.integration_manager import IntegrationManager

        INTEGRATION_AVAILABLE = True
    except ImportError as e:
        logger.warning(f"无法导入集成管理器: {e}")
        INTEGRATION_AVAILABLE = False

# 导入核心分析器
try:
    from .unified_analyzer import analyze_binary as core_analyze_binary
    from .unified_analyzer import detect_file_type as core_detect_file_type
except ImportError:
    try:
        # Try absolute import
        from binary_analysis.unified_analyzer import analyze_binary as core_analyze_binary
        from binary_analysis.unified_analyzer import detect_file_type as core_detect_file_type
    except ImportError as e:
        logger.error(f"无法导入核心分析器: {e}")

        # 定义后备函数
        def core_analyze_binary(file_path: Any, options: Optional[Any] = None) -> Any:
            return {"error": "核心分析器未正确加载"}

        def core_detect_file_type(file_path: Any) -> str:
            import os

            # 简单的文件类型检测后备方案
            if file_path.lower().endswith(".apk") or file_path.lower().endswith(".xapk"):
                return "apk"
            if file_path.lower().endswith(".exe") or file_path.lower().endswith(".dll"):
                return "pe"
            if file_path.lower().endswith(".so") or os.path.basename(file_path).startswith("lib"):
                return "elf"
            if os.path.exists(file_path):
                with open(file_path, "rb") as f:
                    magic = f.read(4)
                    if magic.startswith(b"MZ"):
                        return "pe"
                    if magic.startswith(b"\x7fELF"):
                        return "elf"
                    if magic.startswith(b"PK\x03\x04"):
                        return "apk"
                    if magic in [b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"]:
                        return "macho"
            return "unknown"


class BinaryAnalysisAdapter:
    """
    二进制分析适配器，整合核心分析器和第三方工具
    """

    def __init__(self) -> None:
        """初始化适配器"""
        # 初始化集成管理器
        self.integration_manager = None
        if INTEGRATION_AVAILABLE:
            try:
                self.integration_manager = IntegrationManager()
                logger.info("集成管理器初始化成功")
            except Exception as e:
                logger.error(f"集成管理器初始化失败: {e!s}")

    def analyze(self, file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        分析二进制文件，综合使用核心分析器和第三方工具

        Args:
            file_path: 二进制文件路径
            options: 分析选项，可包含：
                - use_integration: 是否使用集成分析 (默认 True)
                - analysis_depth: 分析深度 (basic, standard, deep)
                - tools: 要使用的第三方工具列表
                - output_format: 输出格式 (json, text)
                - output_file: 输出文件路径
                - plugins: 要使用的插件列表

        Returns:
            分析结果字典
        """
        if not os.path.exists(file_path):
            return {"error": "文件不存在"}

        # 处理默认选项
        if options is None:
            options = {}

        use_integration = options.get("use_integration", True)
        analysis_depth = options.get("analysis_depth", "standard")
        output_format = options.get("output_format", "json")

        # 检测文件类型
        file_type = self._detect_file_type(file_path)
        logger.info(f"检测到文件类型: {file_type}")

        # 核心分析结果
        core_result = self._run_core_analysis(file_path, options)

        # 如果不使用集成分析或集成管理器不可用，则仅返回核心分析结果
        if not use_integration or not self.integration_manager:
            return core_result

        # 第三方工具分析结果
        integration_result = self._run_integration_analysis(file_path, file_type, options)

        # 合并结果
        merged_result = self._merge_results(core_result, integration_result)

        # 保存结果
        if "output_file" in options:
            self._save_result(merged_result, options["output_file"], output_format)

        return merged_result

    def _detect_file_type(self, file_path: str) -> str:
        """
        检测文件类型

        Args:
            file_path: 文件路径

        Returns:
            文件类型
        """
        # 先使用核心检测器
        file_type = core_detect_file_type(file_path)

        # 如果返回 unknown 且集成管理器可用，则使用集成管理器的检测方法
        if file_type == "unknown" and self.integration_manager:
            try:
                file_type = self.integration_manager._detect_file_type(file_path)
            except Exception as e:
                logger.error(f"集成管理器检测文件类型出错: {e!s}")

        return file_type

    def _run_core_analysis(self, file_path: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """
        运行核心分析

        Args:
            file_path: 文件路径
            options: 分析选项

        Returns:
            核心分析结果
        """
        try:
            # 构建核心分析选项
            core_options = {"analysis_depth": options.get("analysis_depth", "standard")}

            if "plugins" in options:
                core_options["plugins"] = options["plugins"]

            # 执行核心分析
            result = core_analyze_binary(file_path, core_options)
            return result
        except Exception as e:
            logger.error(f"核心分析出错: {e!s}")
            return {"error": f"核心分析出错: {e!s}"}

    def _run_integration_analysis(
        self, file_path: str, file_type: str, options: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        运行集成分析

        Args:
            file_path: 文件路径
            file_type: 文件类型
            options: 分析选项

        Returns:
            集成分析结果
        """
        try:
            if not self.integration_manager:
                return {"error": "集成管理器不可用"}

            # 构建集成分析选项
            integration_options = {
                "analyze_type": (
                    "deep"
                    if options.get("analysis_depth") == "deep"
                    else "basic"
                    if options.get("analysis_depth") == "basic"
                    else "standard"
                ),
                "tools": options.get("tools", ["all"]),
            }

            # 执行集成分析
            result = self.integration_manager.analyze_binary(file_path, integration_options)
            return result
        except Exception as e:
            logger.error(f"集成分析出错: {e!s}")
            return {"error": f"集成分析出错: {e!s}"}

    def _merge_results(
        self, core_result: Any, integration_result: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        合并核心分析和集成分析的结果

        Args:
            core_result: 核心分析结果 (可能是字典或其他结果对象)
            integration_result: 集成分析结果

        Returns:
            合并后的结果
        """
        # 如果有任一分析出错，记录错误但继续合并其他部分
        merged = {"file_info": {}, "analysis_results": {}}

        # 如果core_result不是字典，尝试将其转换为字典
        if not isinstance(core_result, dict):
            try:
                # 如果对象有to_dict方法，调用它
                if hasattr(core_result, "to_dict") and callable(core_result.to_dict):
                    core_result_dict = core_result.to_dict()
                # 否则尝试将其转换为字典
                else:
                    core_result_dict = {}
                    # 如果有binary_info属性
                    if hasattr(core_result, "binary_info"):
                        info = core_result.binary_info
                        if hasattr(info, "to_dict") and callable(info.to_dict):
                            core_result_dict["file_info"] = info.to_dict()

                    # 提取其他常见属性
                    for attr in ["sections", "symbols", "imports", "exports", "strings"]:
                        if hasattr(core_result, attr):
                            core_result_dict[attr] = getattr(core_result, attr)
            except Exception as e:
                logger.error(f"将核心分析结果转换为字典时出错: {e!s}")
                core_result_dict = {"error": f"核心分析结果格式错误: {e!s}"}
        else:
            core_result_dict = core_result

        # 记录错误
        if isinstance(core_result_dict, dict) and "error" in core_result_dict:
            merged["core_error"] = core_result_dict["error"]
        if "error" in integration_result:
            merged["integration_error"] = integration_result["error"]

        # 合并文件信息
        if isinstance(core_result_dict, dict) and "file_info" in core_result_dict:
            merged["file_info"].update(core_result_dict["file_info"])
        if "file_info" in integration_result:
            for key, value in integration_result["file_info"].items():
                if key not in merged["file_info"]:
                    merged["file_info"][key] = value

        # 合并分析结果
        if isinstance(core_result_dict, dict) and "analysis_results" in core_result_dict:
            merged["analysis_results"].update(core_result_dict["analysis_results"])

        # 添加第三方分析的特有结果
        for key in integration_result:
            if key not in ["error", "file_info"] and key not in merged:
                merged[key] = integration_result[key]

        # 整合漏洞信息
        merged["vulnerabilities"] = []
        if "vulnerabilities" in integration_result:
            merged["vulnerabilities"].extend(integration_result["vulnerabilities"])

        # 添加集成分析的摘要
        if "summary" in integration_result:
            merged["summary"] = integration_result["summary"]

        # 合并特定于文件类型的信息
        for specific_info in ["android_info", "ios_info", "macho_info", "arm_info"]:
            if specific_info in integration_result:
                merged[specific_info] = integration_result[specific_info]

        return merged

    def _save_result(
        self, result: Dict[str, Any], output_file: str, output_format: str = "json"
    ) -> None:
        """
        保存分析结果

        Args:
            result: 分析结果
            output_file: 输出文件路径
            output_format: 输出格式
        """
        try:
            # 创建输出目录
            output_dir = os.path.dirname(output_file)
            if output_dir and not os.path.exists(output_dir):
                os.makedirs(output_dir)

            # 保存为 JSON 格式
            if output_format == "json":
                with open(output_file, "w", encoding="utf-8") as f:
                    json.dump(result, f, indent=2, ensure_ascii=False)
                logger.info(f"结果已保存到: {output_file}")

            # 保存为文本格式
            elif output_format == "text":
                with open(output_file, "w", encoding="utf-8") as f:
                    self._write_text_result(result, f)
                logger.info(f"结果已保存到: {output_file}")

            else:
                logger.error(f"不支持的输出格式: {output_format}")

        except Exception as e:
            logger.error(f"保存结果出错: {e!s}")

    def _write_text_result(self, result: Dict[str, Any], file: Any) -> None:
        """
        将结果写入文本文件

        Args:
            result: 分析结果
            file: 文件对象
        """
        # 写入文件信息
        file.write("=== 文件信息 ===\n")
        if "file_info" in result:
            for key, value in result["file_info"].items():
                file.write(f"{key}: {value}\n")

        # 写入摘要信息
        if "summary" in result:
            file.write("\n=== 分析摘要 ===\n")
            for key, value in result["summary"].items():
                if isinstance(value, dict):
                    file.write(f"{key}:\n")
                    for k, v in value.items():
                        file.write(f"  {k}: {v}\n")
                else:
                    file.write(f"{key}: {value}\n")

        # 写入漏洞信息
        if "vulnerabilities" in result and result["vulnerabilities"]:
            file.write("\n=== 漏洞信息 ===\n")
            for i, vuln in enumerate(result["vulnerabilities"], 1):
                severity = vuln.get("severity", "").upper()
                file.write(f"{i}. [{severity}] {vuln.get('name', '未知漏洞')}\n")
                if "description" in vuln:
                    file.write(f"   描述: {vuln['description']}\n")
                if "location" in vuln:
                    file.write(f"   位置: {vuln['location']}\n")
                file.write("\n")

        # 写入其他分析结果
        if "analysis_results" in result:
            file.write("\n=== 分析结果 ===\n")
            for plugin_name, plugin_results in result["analysis_results"].items():
                file.write(f"\n[{plugin_name}]\n")
                if isinstance(plugin_results, list):
                    for i, finding in enumerate(plugin_results, 1):
                        if isinstance(finding, dict):
                            severity = finding.get("severity", "").upper()
                            file.write(f"  {i}. [{severity}] {finding.get('description', '')}\n")

                            if "details" in finding:
                                file.write(f"     {finding['details']}\n")
                elif isinstance(plugin_results, dict):
                    for key, value in plugin_results.items():
                        file.write(f"  {key}: {value}\n")
                else:
                    file.write(f"  {plugin_results}\n")


# 创建单例适配器实例
binary_analysis_adapter = BinaryAnalysisAdapter()


def analyze_binary(file_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    分析二进制文件的便捷函数

    Args:
        file_path: 二进制文件路径
        options: 分析选项

    Returns:
        分析结果
    """
    return binary_analysis_adapter.analyze(file_path, options)
