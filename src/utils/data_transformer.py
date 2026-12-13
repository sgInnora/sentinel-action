#!/usr/bin/env python3

"""
数据转换器

提供各种数据格式之间的转换工具，用于标准化和处理分析结果。
"""

import json
import logging
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class DataTransformer:
    """数据转换器，提供各种格式转换功能"""

    def __init__(self) -> None:
        """初始化数据转换器"""
        pass

    def normalize_security_findings(
        self, findings: List[Dict[str, Any]], source: str = None
    ) -> List[Dict[str, Any]]:
        """
        标准化安全发现结果

        Args:
            findings: 安全发现列表
            source: 数据来源

        Returns:
            标准化后的安全发现列表
        """
        normalized = []

        for finding in findings:
            if not isinstance(finding, dict):
                continue

            normalized_finding = {
                "type": finding.get("type", "unknown"),
                "name": finding.get("name", finding.get("title", "未知问题")),
                "description": finding.get("description", finding.get("message", "")),
                "severity": self._normalize_severity(finding.get("severity", "medium")),
                "category": finding.get("category", finding.get("group", "未分类")),
            }

            # 添加可选字段
            for field in ["file", "line", "column", "code", "cwe", "cvss", "cvss_vector"]:
                if field in finding:
                    normalized_finding[field] = finding[field]

            # 添加来源
            if source:
                normalized_finding["source"] = source

            normalized.append(normalized_finding)

        return normalized

    def _normalize_severity(self, severity: str) -> str:
        """
        标准化严重性级别

        Args:
            severity: 原始严重性级别

        Returns:
            标准化后的严重性级别
        """
        severity = str(severity).lower()

        if "critical" in severity or "致命" in severity:
            return "critical"
        if "high" in severity or "严重" in severity or "dangerous" in severity:
            return "high"
        if "medium" in severity or "中" in severity or "normal" in severity:
            return "medium"
        if "low" in severity or "低" in severity:
            return "low"
        if "info" in severity or "信息" in severity:
            return "info"
        return "medium"  # 默认中等严重性

    def normalize_permissions(
        self, permissions: List[Dict[str, Any]], source: str = None
    ) -> List[Dict[str, Any]]:
        """
        标准化权限数据

        Args:
            permissions: 权限数据列表
            source: 数据来源

        Returns:
            标准化后的权限列表
        """
        normalized = []

        for perm in permissions:
            if not isinstance(perm, dict):
                continue

            normalized_perm = {
                "name": perm.get("name", "未知权限"),
                "description": perm.get("description", ""),
                "severity": self._normalize_severity(perm.get("severity", "medium")),
                "status": perm.get("status", ""),
            }

            # 添加来源
            if source:
                normalized_perm["source"] = source

            normalized.append(normalized_perm)

        return normalized

    def convert_mobsf_to_standard(self, mobsf_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        将MobSF数据转换为标准格式

        Args:
            mobsf_data: MobSF分析数据

        Returns:
            标准格式的数据
        """
        # 此函数实现在MobSFDataIntegrator中
        return mobsf_data

    def convert_json_to_csv(self, json_data: Dict[str, Any], csv_fields: List[str]) -> str:
        """
        将JSON数据转换为CSV格式

        Args:
            json_data: JSON数据
            csv_fields: CSV字段列表

        Returns:
            CSV格式的字符串
        """
        try:
            import csv
            from io import StringIO

            output = StringIO()
            writer = csv.DictWriter(output, fieldnames=csv_fields)
            writer.writeheader()

            if isinstance(json_data, dict):
                writer.writerow({k: json_data.get(k, "") for k in csv_fields})
            elif isinstance(json_data, list):
                for item in json_data:
                    if isinstance(item, dict):
                        writer.writerow({k: item.get(k, "") for k in csv_fields})

            return output.getvalue()

        except Exception as e:
            logger.error(f"转换JSON到CSV失败: {e!s}")
            return ""

    def extract_fields(self, data: Dict[str, Any], field_paths: Dict[str, str]) -> Dict[str, Any]:
        """
        从数据中提取特定字段

        Args:
            data: 数据字典
            field_paths: 字段路径映射 {"目标字段名": "源字段路径"}

        Returns:
            提取的字段字典
        """
        result = {}

        for target_field, source_path in field_paths.items():
            value = self._get_nested_value(data, source_path)
            if value is not None:
                result[target_field] = value

        return result

    def _get_nested_value(self, data: Dict[str, Any], path: str) -> Any:
        """
        获取嵌套字典中的值

        Args:
            data: 嵌套字典
            path: 路径字符串，用点分隔，如"a.b.c"

        Returns:
            路径对应的值，如果不存在则返回None
        """
        if not path:
            return None

        keys = path.split(".")
        current = data

        for key in keys:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return None

        return current
