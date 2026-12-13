#!/usr/bin/env python3
"""
iOS应用分析集成模块

将iOS应用分析功能集成到Innora-Sentinel统一分析引擎中。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import logging
import os
import sys
from pathlib import Path


# 配置日志
logger = logging.getLogger(__name__)

# 导入IPA分析适配器
from typing import Any, Optional

from .ipa_adapter import IPAAdapter


class IPAAnalysisAdapter:
    """IPA分析适配器，用于与统一分析引擎集成"""

    def __init__(self, config: Optional[Any] = None) -> None:
        """
        初始化IPA分析适配器

        参数:
            config (dict): 适配器配置
        """
        self.config = config or {}
        self.adapter = IPAAdapter(self.config)

    def analyze(self, file_path: Any, options: Optional[Any] = None) -> Any:
        """
        分析IPA文件

        参数:
            file_path (str): IPA文件路径
            options (dict): 分析选项

        返回:
            dict: 分析结果
        """
        # 转换选项格式
        adapter_options = self._convert_options(options)

        # 调用适配器
        result = self.adapter.analyze(file_path, adapter_options)

        # 转换结果格式
        return self._convert_result(result)

    def _convert_options(self, options: Any) -> None:
        """转换选项格式"""
        if not options:
            return None

        # 转换通用选项到适配器特定选项
        adapter_options = {}

        # 映射分析级别
        level_map = {
            "basic": "basic",
            "standard": "standard",
            "deep": "deep",
            "comprehensive": "comprehensive",
        }

        if "level" in options:
            adapter_options["scan_level"] = level_map.get(options["level"], "standard")

        # 映射其他选项
        if "extract_resources" in options:
            adapter_options["extract_resources"] = options["extract_resources"]

        if "dynamic_analysis" in options:
            adapter_options["dynamic_analysis"] = options["dynamic_analysis"]

        # 添加适配器特有选项
        for key in [
            "decrypt_binary",
            "analyze_frameworks",
            "simulator_device",
            "simulator_os",
            "timeout",
        ]:
            if key in options:
                adapter_options[key] = options[key]

        return adapter_options

    def _convert_result(self, result: Any) -> Any:
        """转换结果格式"""
        if not result:
            return {"success": False, "error": "分析失败，未得到结果"}

        if not result.get("success", False):
            return {"success": False, "error": result.get("error", "未知错误")}

        # 提取和转换结果
        unified_result = {
            "success": True,
            "file_path": result.get("file_path", ""),
            "duration": result.get("duration", 0),
            "timestamp": result.get("timestamp", ""),
            "vulnerabilities": [],
        }

        # 提取漏洞信息
        integrated_results = result.get("results", {})
        security_findings = integrated_results.get("security_findings", {})
        vulnerabilities = security_findings.get("vulnerabilities", [])

        # 转换漏洞格式
        for vuln in vulnerabilities:
            unified_vuln = {
                "id": vuln.get("rule_id", ""),
                "name": vuln.get("rule_name", ""),
                "type": vuln.get("issue_type", ""),
                "description": vuln.get("issue_description", ""),
                "severity": vuln.get("severity", "medium"),
                "category": vuln.get("category", ""),
                "evidence": vuln.get("evidence", ""),
                "recommendation": vuln.get("recommendation", ""),
                "platform": "ios",
            }

            unified_result["vulnerabilities"].append(unified_vuln)

        # 添加摘要信息
        unified_result["summary"] = {
            "total_vulnerabilities": len(vulnerabilities),
            "by_severity": security_findings.get("issues_by_severity", {}),
            "security_score": integrated_results.get("security_score", 0),
        }

        # 添加应用信息
        app_info = integrated_results.get("app_info", {})
        binary_info = integrated_results.get("binary_info", {})

        unified_result["application"] = {
            "name": app_info.get("display_name", ""),
            "bundle_id": app_info.get("bundle_id", ""),
            "version": app_info.get("version", ""),
            "build_version": app_info.get("build_version", ""),
            "min_os_version": app_info.get("min_os_version", ""),
            "sdk_version": app_info.get("sdk_version", ""),
            "architectures": binary_info.get("architectures", []),
            "file_size": binary_info.get("file_size", 0),
            "is_encrypted": result.get("results", {}).get("is_encrypted", False),
        }

        # 添加权限信息
        if "permissions" in app_info:
            unified_result["permissions"] = []
            for key, perm in app_info["permissions"].items():
                unified_result["permissions"].append(
                    {
                        "name": perm.get("name", ""),
                        "description": perm.get("description", ""),
                        "key": key,
                    }
                )

        # 添加安全特性
        if "security_features" in binary_info:
            unified_result["security_features"] = binary_info["security_features"]

        # 添加建议
        unified_result["recommendations"] = integrated_results.get("recommendations", [])

        return unified_result


def register_with_unified_engine() -> bool:
    """将IPA分析适配器注册到统一分析引擎"""
    try:
        # 尝试导入统一分析引擎
        from src.unified_framework import AdapterRegistry, analyzer

        # 创建适配器
        ipa_adapter = IPAAnalysisAdapter()

        # 注册适配器
        registry = AdapterRegistry.get_instance()
        registry.register_adapter(".ipa", ipa_adapter, "iOS Application")

        logger.info("IPA分析适配器已注册到统一分析引擎")
        return True

    except ImportError:
        logger.warning("无法导入统一分析引擎，IPA分析适配器未注册")
        return False
    except Exception as e:
        logger.error(f"注册IPA分析适配器时出错: {e}")
        return False


# 在模块导入时自动注册适配器
try:
    register_with_unified_engine()
except Exception as e:
    logger.warning(f"自动注册IPA分析适配器失败: {e}")
