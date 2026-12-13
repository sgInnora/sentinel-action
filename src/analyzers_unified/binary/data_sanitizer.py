#!/usr/bin/env python3

"""
文件脱敏模块 v0.3.8

对上传样本中的敏感字符串进行自动替换。

作者: Claude
日期: 2026-02-16
版本: 0.3.8-beta
"""

import hashlib
import logging
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger("binary_analysis.data_sanitizer")


@dataclass
class SanitizationResult:
    """脱敏结果"""

    original_size: int
    sanitized_size: int
    replacements: List[Dict[str, str]]
    removed_count: int


class DataSanitizer:
    """
    数据脱敏器

    支持:
    - 邮箱地址脱敏
    - IP地址脱敏
    - 用户名/路径脱敏
    - API密钥脱敏
    - 自定义规则
    """

    # 默认脱敏模式
    DEFAULT_PATTERNS = {
        # 邮箱
        r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}": "email@example.com",
        # IPv4
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b": "[IP]",
        # IPv6
        r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}": "[IPv6]",
        # 文件路径
        r'[A-Za-z]:\\[^:*?"<>|\r\n]+': "[PATH]",
        # API密钥 (常见格式)
        r'(?:api[_-]?key|apikey|secret[_-]?key)\s*[=:]\s*["\']?[a-zA-Z0-9_\-]{20,}["\']?': "[API_KEY]",
        # AWS密钥
        r"(?:AKIA|ABIA|ACCA)[A-Z0-9]{16}": "[AWS_KEY]",
        # JWT
        r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*": "[JWT]",
        # 比特币地址
        r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}": "[BTC]",
        # 私钥
        r"-----BEGIN [A-Z]+ PRIVATE KEY-----": "[PRIVATE_KEY]",
        # 信用卡号
        r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b": "[CREDIT_CARD]",
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化脱敏器"""
        self.config = config or {}
        self.patterns = self._compile_patterns()
        self.custom_rules = self.config.get("custom_rules", {})

    def _compile_patterns(self) -> List[Tuple[re.Pattern, str]]:
        """编译脱敏模式"""
        compiled = []
        for pattern, replacement in self.DEFAULT_PATTERNS.items():
            try:
                compiled.append((re.compile(pattern, re.IGNORECASE), replacement))
            except re.error as e:
                logger.error(f"Invalid pattern {pattern}: {e}")
        return compiled

    def sanitize(self, data: bytes) -> SanitizationResult:
        """
        脱敏数据

        Args:
            data: 原始数据

        Returns:
            SanitizationResult: 脱敏结果
        """
        original_size = len(data)
        text = data.decode("utf-8", errors="ignore")
        replacements = []

        # 应用默认模式
        for pattern, replacement in self.patterns:
            for match in pattern.finditer(text):
                original = match.group()
                # 检查是否已处理过相同的原始值
                if original not in [r["original"] for r in replacements]:
                    text = text.replace(original, replacement)
                    replacements.append(
                        {
                            "type": "pattern",
                            "original": original[:50] + "..." if len(original) > 50 else original,
                            "replacement": replacement,
                        }
                    )

        # 应用自定义规则
        for rule_name, rule_config in self.custom_rules.items():
            pattern = rule_config.get("pattern")
            replacement = rule_config.get("replacement", "[REDACTED]")

            if pattern:
                try:
                    compiled = re.compile(pattern, re.IGNORECASE)
                    for match in compiled.finditer(text):
                        original = match.group()
                        text = text.replace(original, replacement)
                        replacements.append(
                            {
                                "type": "custom",
                                "rule": rule_name,
                                "original": original[:50],
                                "replacement": replacement,
                            }
                        )
                except re.error as e:
                    logger.error(f"Invalid custom rule {rule_name}: {e}")

        sanitized_data = text.encode("utf-8")
        sanitized_size = len(sanitized_data)

        return SanitizationResult(
            original_size=original_size,
            sanitized_size=sanitized_size,
            replacements=replacements,
            removed_count=len(replacements),
        )

    def sanitize_file(self, input_path: str, output_path: str) -> SanitizationResult:
        """
        脱敏文件

        Args:
            input_path: 输入文件路径
            output_path: 输出文件路径

        Returns:
            SanitizationResult: 脱敏结果
        """
        with open(input_path, "rb") as f:
            data = f.read()

        result = self.sanitize(data)

        with open(output_path, "wb") as f:
            f.write(data[: result.original_size - result.sanitized_size])

        logger.info(f"Sanitized {input_path}: {result.removed_count} replacements")

        return result

    def add_custom_rule(self, name: str, pattern: str, replacement: str = "[REDACTED]") -> None:
        """添加自定义规则"""
        self.custom_rules[name] = {
            "pattern": pattern,
            "replacement": replacement,
        }
        logger.info(f"Added custom rule: {name}")


def sanitize_data(data: bytes) -> Tuple[bytes, int]:
    """
    便捷脱敏函数

    Args:
        data: 原始数据

    Returns:
        Tuple[脱敏后数据, 替换数量]
    """
    sanitizer = DataSanitizer()
    result = sanitizer.sanitize(data)
    # 将脱敏后的文本转换回bytes
    sanitized_text = data.decode("utf-8", errors="ignore")
    for r in result.replacements:
        if r["type"] == "pattern":
            sanitized_text = sanitized_text.replace(r["original"], r["replacement"])
    return sanitized_text.encode("utf-8"), result.removed_count
