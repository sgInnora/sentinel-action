#!/usr/bin/env python3

"""
二进制字符串分类工具

此模块提供提取和分类二进制文件中字符串的功能。
能够从二进制文件中提取ASCII和Unicode字符串，并根据内容对其进行分类，
如URL、文件路径、IP地址、命令、凭证、加密相关等。

作者: Claude
日期: 2025-04-06
"""

import logging
import re
from typing import Any, Dict, List, Optional


logger = logging.getLogger("binary_analysis.utils.string_classifier")

# 字符串分类常量
STRING_CLASS_UNKNOWN = "UNKNOWN"
STRING_CLASS_URL = "URL"
STRING_CLASS_PATH = "PATH"
STRING_CLASS_IP = "IP"
STRING_CLASS_COMMAND = "COMMAND"
STRING_CLASS_CREDENTIAL = "CREDENTIAL"
STRING_CLASS_CRYPTO = "CRYPTO"
STRING_CLASS_SENSITIVE = "SENSITIVE"
STRING_CLASS_EMAIL = "EMAIL"
STRING_CLASS_API_KEY = "API_KEY"
STRING_CLASS_REGISTRY = "REGISTRY"
STRING_CLASS_CONFIG = "CONFIG"


def classify_string(value: str) -> str:
    """根据内容对字符串进行分类

    Args:
        value: 字符串值

    Returns:
        字符串分类
    """
    # URL 检测 (http://, https://, ftp://)
    if re.match(r"^(https?|ftp)://", value):
        return STRING_CLASS_URL

    # 电子邮件检测
    if re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", value):
        return STRING_CLASS_EMAIL

    # 文件路径检测
    if re.match(r"^(/[\w\-\.]+)+", value) or re.match(r"^[A-Za-z]:\\", value):
        return STRING_CLASS_PATH

    # Windows注册表路径检测
    if re.match(r"^HKEY_[A-Z_]+\\", value):
        return STRING_CLASS_REGISTRY

    # IP 地址检测
    if re.match(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", value):
        return STRING_CLASS_IP

    # 命令行检测
    if any(
        cmd in value
        for cmd in ["/bin/sh", "/bin/bash", "exec ", "system(", "`", "cmd.exe", "powershell"]
    ):
        return STRING_CLASS_COMMAND

    # 密码/凭证检测
    if any(kw in value.lower() for kw in ["password", "passwd", "secret", "credential", "api_key"]):
        return STRING_CLASS_CREDENTIAL

    # API密钥检测 (常见的格式特征)
    if (
        re.match(r"[A-Za-z0-9]{32,}", value)
        or "key" in value.lower()
        and re.match(r"[A-Za-z0-9+/=]{16,}", value)
    ):
        return STRING_CLASS_API_KEY

    # 加密相关检测
    if any(
        kw in value for kw in ["AES", "DES", "RSA", "SHA", "MD5", "crypt", "encrypt", "decrypt"]
    ):
        return STRING_CLASS_CRYPTO

    # 配置文件路径检测
    if any(
        ext in value.lower()
        for ext in [".conf", ".config", ".ini", ".json", ".xml", ".yml", ".yaml"]
    ):
        return STRING_CLASS_CONFIG

    # 其他明显的敏感信息
    if any(kw in value.lower() for kw in ["private", "sensitive", "internal", "confidential"]):
        return STRING_CLASS_SENSITIVE

    # 默认分类
    return STRING_CLASS_UNKNOWN


def is_suspicious_string(classification: str) -> bool:
    """判断给定的字符串分类是否可疑

    Args:
        classification: 字符串分类

    Returns:
        如果是可疑分类，返回True，否则返回False
    """
    suspicious_classes = [
        STRING_CLASS_COMMAND,
        STRING_CLASS_CREDENTIAL,
        STRING_CLASS_API_KEY,
        STRING_CLASS_SENSITIVE,
    ]

    return classification in suspicious_classes


def get_sensitive_string_patterns() -> Dict[str, re.Pattern]:
    """获取敏感字符串的正则表达式模式

    Returns:
        敏感字符串模式字典
    """
    return {
        "api_key": re.compile(
            r'api[_\-\.]?key[_\-\.]?=\s*[\'"]?([a-zA-Z0-9]{16,})[\'"]?', re.IGNORECASE
        ),
        "aws_key": re.compile(r"(AKIA[0-9A-Z]{16})", re.IGNORECASE),
        "password": re.compile(r'password[_\-\.]?=\s*[\'"]?(\S+)[\'"]?', re.IGNORECASE),
        "credit_card": re.compile(r"[3-6]\d{3}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}"),
        "ssh_key": re.compile(r"-----BEGIN [DR]SA PRIVATE KEY-----"),
        "ip_addr": re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
        "email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
        "token": re.compile(r'token[_\-\.]?=\s*[\'"]?([a-zA-Z0-9]{16,})[\'"]?', re.IGNORECASE),
        "secret": re.compile(r'secret[_\-\.]?=\s*[\'"]?(\S+)[\'"]?', re.IGNORECASE),
    }


def find_sensitive_strings(strings: List[str]) -> List[Dict[str, Any]]:
    """在字符串列表中查找敏感信息

    Args:
        strings: 字符串列表

    Returns:
        包含敏感信息的字典列表
    """
    sensitive_patterns = get_sensitive_string_patterns()
    sensitive_strings = []

    for string in strings:
        for pattern_type, pattern in sensitive_patterns.items():
            matches = pattern.findall(string)
            if matches:
                for match in matches:
                    sensitive_strings.append(
                        {
                            "type": pattern_type,
                            "value": match if isinstance(match, str) else match[0],
                            "full_string": string,
                        }
                    )

    return sensitive_strings
