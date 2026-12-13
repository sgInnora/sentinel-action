#!/usr/bin/env python3

"""
通用二进制分析功能模块

此模块提供与特定二进制格式无关的通用分析功能，包括跨平台特征检测、漏洞识别模式、
常见库函数分析和统一的安全评分系统。

作者: Claude
日期: 2025-04-06
"""

import hashlib
import logging
import math
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from ..core.binary_format_analyzer import (
    BinaryAnalysisResult,
    BinaryExport,
    BinaryImport,
    BinaryInfo,
    BinarySection,
    BinaryString,
    BinarySymbol,
    BinaryType,
)
from ..utils.entropy_calculator import calculate_entropy, is_probably_packed
from ..utils.string_classifier import (
    STRING_CLASS_COMMAND,
    STRING_CLASS_CREDENTIAL,
    STRING_CLASS_URL,
    classify_string,
    is_suspicious_string,
)


logger = logging.getLogger("binary_analysis.common")

# 安全风险等级
RISK_NONE = "none"  # 没有明显风险
RISK_LOW = "low"  # 低风险
RISK_MEDIUM = "medium"  # 中等风险
RISK_HIGH = "high"  # 高风险
RISK_CRITICAL = "critical"  # 严重风险


class SecurityScoreEvaluator:
    """二进制文件安全评分系统"""

    # 权重配置
    WEIGHTS = {
        # 保护机制
        "protections": {
            "aslr": 10,  # 地址空间布局随机化
            "dep": 10,  # 数据执行保护
            "stack_canary": 8,  # 栈保护
            "pie": 8,  # 位置无关代码
            "relro": 6,  # 重定位只读
            "fortify": 6,  # 强化源码
            "stripped": 4,  # 符号表剥离
            "code_signing": 8,  # 代码签名
            "arc": 5,  # 自动引用计数(Objective-C)
        },
        # 可疑特征
        "suspicious": {
            "HIGH_ENTROPY": 8,  # 高熵段（可能加密/混淆）
            "WRITABLE_AND_EXECUTABLE": 10,  # 可写可执行段
            "ANTI_DEBUGGING": 8,  # 反调试技术
            "SUSPICIOUS_IMPORT": 6,  # 可疑导入
            "SUSPICIOUS_STRINGS": 5,  # 可疑字符串
            "KNOWN_VULNERABILITY": 10,  # 已知漏洞
            "INSECURE_FUNCTION": 8,  # 不安全函数
            "SUSPICIOUS_SECTION": 7,  # 可疑段名称
            "SUSPICIOUS_ENTITLEMENT": 6,  # 可疑权限(macOS/iOS)
        },
    }

    # 严重性权重
    SEVERITY_MULTIPLIER = {"low": 0.5, "medium": 1.0, "high": 2.0, "critical": 3.0}

    @classmethod
    def calculate_score(cls, analysis_result: BinaryAnalysisResult) -> Dict[str, Any]:
        """计算二进制文件的安全评分

        Args:
            analysis_result: 二进制分析结果

        Returns:
            安全评分信息
        """
        # 初始评分为100（满分）
        base_score = 100
        deductions = []
        bonus = []
        protection_score = 0
        protection_max_score = 0
        suspicious_count = 0
        risk_level = RISK_NONE

        # 获取安全特性
        security_features = {}
        if "security_features" in analysis_result.format_specific_info:
            security_features = analysis_result.format_specific_info["security_features"]

        # 评估保护机制
        for feature, weight in cls.WEIGHTS["protections"].items():
            protection_max_score += weight

            # 特殊处理某些特性
            if (
                feature == "code_signing"
                and analysis_result.binary_info.binary_type == BinaryType.ELF
            ):
                # ELF通常不使用代码签名，忽略此项
                continue

            if feature == "arc" and analysis_result.binary_info.binary_type != BinaryType.MACHO:
                # ARC仅适用于Mach-O/Objective-C
                continue

            # 检查保护机制是否启用
            enabled = security_features.get(feature, False)
            if enabled:
                protection_score += weight
                bonus.append(
                    {"type": feature, "description": f"启用了 {feature} 保护", "points": weight}
                )
            else:
                # 根据保护机制的重要性扣分
                deduct = weight
                deductions.append(
                    {"type": feature, "description": f"未启用 {feature} 保护", "points": -deduct}
                )

        # 评估可疑特征
        for feature in analysis_result.suspicious_features:
            feature_type = feature["type"]
            severity = feature.get("severity", "medium")

            if feature_type in cls.WEIGHTS["suspicious"]:
                weight = cls.WEIGHTS["suspicious"][feature_type]
                # 根据严重性调整权重
                multiplier = cls.SEVERITY_MULTIPLIER.get(severity, 1.0)
                deduct = weight * multiplier

                deductions.append(
                    {
                        "type": feature_type,
                        "description": feature["description"],
                        "severity": severity,
                        "points": -deduct,
                    }
                )

                base_score -= deduct
                suspicious_count += 1

        # 计算保护得分百分比
        protection_percentage = 0
        if protection_max_score > 0:
            protection_percentage = (protection_score / protection_max_score) * 100

        # 确定总体风险等级
        if base_score < 50:
            risk_level = RISK_CRITICAL
        elif base_score < 70:
            risk_level = RISK_HIGH
        elif base_score < 85:
            risk_level = RISK_MEDIUM
        elif base_score < 95:
            risk_level = RISK_LOW
        else:
            risk_level = RISK_NONE

        # 确保评分在0-100之间
        final_score = max(0, min(100, base_score))

        return {
            "score": final_score,
            "risk_level": risk_level,
            "protection_score": protection_percentage,
            "suspicious_count": suspicious_count,
            "deductions": deductions,
            "bonus": bonus,
            "details": {
                "enabled_protections": [key for key, value in security_features.items() if value],
                "missing_protections": [
                    key for key, value in security_features.items() if not value
                ],
                "suspicious_features": analysis_result.suspicious_features,
            },
        }


class VulnerabilityScanner:
    """已知漏洞识别模式扫描器"""

    # 已知漏洞模式数据库
    # 格式: {
    #     "name": 漏洞名称,
    #     "cve": CVE编号,
    #     "binary_types": 适用的二进制类型列表,
    #     "signatures": 特征签名列表,
    #     "description": 漏洞描述,
    #     "severity": 严重性,
    #     "reference": 参考链接
    # }
    VULNERABILITY_PATTERNS = [
        {
            "name": "Heartbleed",
            "cve": "CVE-2014-0160",
            "binary_types": [BinaryType.ELF, BinaryType.PE, BinaryType.MACHO],
            "signatures": [
                {"type": "string", "pattern": "heartbeat", "context": "openssl"},
                {"type": "function", "pattern": "dtls1_process_heartbeat"},
                {"type": "version", "pattern": "OpenSSL 1\\.0\\.1[a-f]"},
            ],
            "description": "OpenSSL加密软件库的严重漏洞，允许攻击者从内存中读取敏感数据",
            "severity": RISK_CRITICAL,
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2014-0160",
        },
        {
            "name": "ShellShock",
            "cve": "CVE-2014-6271",
            "binary_types": [BinaryType.ELF],
            "signatures": [
                {"type": "string", "pattern": "_parse_bashenv", "context": "bash"},
                {"type": "function", "pattern": "parse_and_execute"},
                {"type": "version", "pattern": "GNU bash, version [1-4]\\."},
            ],
            "description": "Bash命令处理漏洞，允许远程攻击者执行任意代码",
            "severity": RISK_CRITICAL,
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2014-6271",
        },
        {
            "name": "Log4Shell",
            "cve": "CVE-2021-44228",
            "binary_types": [BinaryType.JAR],
            "signatures": [
                {"type": "string", "pattern": "org/apache/logging/log4j"},
                {"type": "string", "pattern": "JndiLookup"},
                {"type": "version", "pattern": "log4j-core-2\\.[0-9]\\.[0-9].*\\.jar"},
            ],
            "description": "Log4j 2中的JNDI注入漏洞，可能导致远程代码执行",
            "severity": RISK_CRITICAL,
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        },
        {
            "name": "EternalBlue",
            "cve": "CVE-2017-0144",
            "binary_types": [BinaryType.PE],
            "signatures": [
                {"type": "string", "pattern": "SMB"},
                {"type": "function", "pattern": "SrvOs2FeaListSizeToNt"},
                {"type": "string", "pattern": "srv.*\\.sys"},
            ],
            "description": "Windows SMB服务器中的缓冲区溢出漏洞，允许远程攻击者执行任意代码",
            "severity": RISK_CRITICAL,
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2017-0144",
        },
        {
            "name": "Dirty COW",
            "cve": "CVE-2016-5195",
            "binary_types": [BinaryType.ELF],
            "signatures": [
                {"type": "function", "pattern": "get_user_pages"},
                {"type": "string", "pattern": "ptrace_attach"},
                {"type": "string", "pattern": "write_to_/proc/self/mem"},
            ],
            "description": "Linux内核竞争条件漏洞，可能导致本地提权",
            "severity": RISK_HIGH,
            "reference": "https://nvd.nist.gov/vuln/detail/CVE-2016-5195",
        },
    ]

    @classmethod
    def scan(cls, analysis_result: BinaryAnalysisResult) -> List[Dict[str, Any]]:
        """扫描已知漏洞模式

        Args:
            analysis_result: 二进制分析结果

        Returns:
            匹配的漏洞列表
        """
        vulnerabilities = []
        binary_type = analysis_result.binary_info.binary_type

        # 对每个已知漏洞模式进行匹配
        for pattern in cls.VULNERABILITY_PATTERNS:
            # 跳过不适用于当前二进制类型的漏洞
            if binary_type not in pattern["binary_types"]:
                continue

            # 检查所有签名是否匹配
            matches = []
            for signature in pattern["signatures"]:
                sig_type = signature["type"]
                sig_pattern = signature["pattern"]

                if sig_type == "string":
                    # 在提取的字符串中搜索
                    context = signature.get("context", "")
                    for string in analysis_result.strings:
                        if re.search(sig_pattern, string.value, re.IGNORECASE):
                            if not context or (
                                string.classification and context in string.classification
                            ):
                                matches.append(
                                    {
                                        "type": "string",
                                        "value": string.value,
                                        "pattern": sig_pattern,
                                    }
                                )
                                break

                elif sig_type == "function":
                    # 在符号表中搜索
                    for symbol in analysis_result.symbols:
                        if re.search(sig_pattern, symbol.name, re.IGNORECASE):
                            matches.append(
                                {"type": "function", "value": symbol.name, "pattern": sig_pattern}
                            )
                            break

                elif sig_type == "version":
                    # 在字符串中搜索版本信息
                    for string in analysis_result.strings:
                        if re.search(sig_pattern, string.value, re.IGNORECASE):
                            matches.append(
                                {"type": "version", "value": string.value, "pattern": sig_pattern}
                            )
                            break

            # 检查匹配程度
            match_percentage = len(matches) / len(pattern["signatures"]) * 100

            # 如果匹配度达到50%以上，认为存在漏洞
            if match_percentage >= 50:
                vulnerabilities.append(
                    {
                        "name": pattern["name"],
                        "cve": pattern["cve"],
                        "description": pattern["description"],
                        "severity": pattern["severity"],
                        "reference": pattern["reference"],
                        "confidence": match_percentage,
                        "matches": matches,
                    }
                )

        return vulnerabilities


class InsecureFunctionDetector:
    """不安全函数检测器"""

    # 不安全函数数据库
    # 格式: {"函数名": {"description": 描述, "alternative": 安全替代, "risk": 风险等级}}
    INSECURE_FUNCTIONS = {
        # 字符串处理函数
        "strcpy": {
            "description": "容易导致缓冲区溢出，没有边界检查",
            "alternative": "strncpy, strlcpy",
            "risk": RISK_HIGH,
        },
        "strcat": {
            "description": "容易导致缓冲区溢出，没有边界检查",
            "alternative": "strncat, strlcat",
            "risk": RISK_HIGH,
        },
        "sprintf": {
            "description": "容易导致缓冲区溢出，没有边界检查",
            "alternative": "snprintf",
            "risk": RISK_HIGH,
        },
        "gets": {
            "description": "极不安全，总是存在溢出风险",
            "alternative": "fgets",
            "risk": RISK_CRITICAL,
        },
        # 内存操作函数
        "memcpy": {
            "description": "内存复制可能发生溢出，使用时需小心检查边界",
            "alternative": "使用有边界检查的memcpy实现",
            "risk": RISK_MEDIUM,
        },
        "malloc": {
            "description": "内存分配需要检查返回值并确保正确释放",
            "alternative": "使用RAII或智能指针",
            "risk": RISK_LOW,
        },
        # 权限与命令执行函数
        "system": {
            "description": "执行系统命令，可能导致命令注入",
            "alternative": "execve并进行严格参数校验",
            "risk": RISK_HIGH,
        },
        "exec": {
            "description": "执行可能不受信任的程序",
            "alternative": "使用受限环境执行",
            "risk": RISK_HIGH,
        },
        "popen": {
            "description": "执行系统命令并创建管道，可能导致命令注入",
            "alternative": "使用更安全的IPC机制",
            "risk": RISK_HIGH,
        },
        # 文件操作函数
        "fopen": {
            "description": "文件操作需要检查路径和权限",
            "alternative": "使用权限机制限制或沙盒",
            "risk": RISK_MEDIUM,
        },
        "chmod": {
            "description": "修改文件权限可能导致安全问题",
            "alternative": "最小权限原则",
            "risk": RISK_MEDIUM,
        },
        # 随机数函数
        "rand": {
            "description": "不适合安全用途的伪随机数生成器",
            "alternative": "使用密码学安全的随机数生成器",
            "risk": RISK_MEDIUM,
        },
        "random": {
            "description": "不适合安全用途的伪随机数生成器",
            "alternative": "使用密码学安全的随机数生成器",
            "risk": RISK_MEDIUM,
        },
        # 网络相关函数
        "recv": {
            "description": "网络数据接收需要边界检查和验证",
            "alternative": "实现正确的缓冲区管理",
            "risk": RISK_MEDIUM,
        },
        "connect": {
            "description": "网络连接应验证目标和使用加密",
            "alternative": "使用TLS/SSL",
            "risk": RISK_LOW,
        },
    }

    @classmethod
    def detect(cls, analysis_result: BinaryAnalysisResult) -> List[Dict[str, Any]]:
        """检测二进制文件中的不安全函数

        Args:
            analysis_result: 二进制分析结果

        Returns:
            检测到的不安全函数列表
        """
        detected_functions = []

        # 检查导入表
        for imp in analysis_result.imports:
            func_name = imp.name.split("@")[0].strip()  # 处理可能的装饰

            # 检查是否是已知的不安全函数
            if func_name in cls.INSECURE_FUNCTIONS:
                func_info = cls.INSECURE_FUNCTIONS[func_name]
                detected_functions.append(
                    {
                        "function": func_name,
                        "type": "import",
                        "library": imp.library,
                        "description": func_info["description"],
                        "alternative": func_info["alternative"],
                        "risk": func_info["risk"],
                    }
                )

        # 检查导出表（可能表明该二进制文件自己实现了不安全函数）
        for exp in analysis_result.exports:
            func_name = exp.name.split("@")[0].strip()

            if func_name in cls.INSECURE_FUNCTIONS:
                func_info = cls.INSECURE_FUNCTIONS[func_name]
                detected_functions.append(
                    {
                        "function": func_name,
                        "type": "export",
                        "description": func_info["description"],
                        "alternative": func_info["alternative"],
                        "risk": func_info["risk"],
                    }
                )

        # 检查符号表
        for symbol in analysis_result.symbols:
            if symbol.type == "FUNC":
                func_name = symbol.name.split("@")[0].strip()

                if func_name in cls.INSECURE_FUNCTIONS:
                    func_info = cls.INSECURE_FUNCTIONS[func_name]
                    detected_functions.append(
                        {
                            "function": func_name,
                            "type": "symbol",
                            "address": symbol.address,
                            "description": func_info["description"],
                            "alternative": func_info["alternative"],
                            "risk": func_info["risk"],
                        }
                    )

        return detected_functions


class StringAnalyzer:
    """增强字符串分析器"""

    # 特殊关注的字符串模式
    PATTERNS = {
        "api_key": r"[A-Za-z0-9_-]{20,40}",
        "aws_key": r"AKIA[0-9A-Z]{16}",
        "ip_address": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
        "url": r"https?://[^\s/$.?#].[^\s]*",
        "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
        "jwt": r"eyJ[a-zA-Z0-9_-]{5,}\.eyJ[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]{5,}",
        "private_key": r"-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----",
        "password": r"(?i)password|passwd|pwd|secret|credentials",
        "file_path": r"/(?:[^/\0]+/)*[^/\0]+",
        "windows_path": r"[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]*",
        "error_message": r"(?i)error|exception|fail|fatal",
        "version": r"v?\d+\.\d+\.\d+(?:-[a-zA-Z0-9]+)?",
        "command": r"(?i)command|cmd|exec|run|script",
    }

    @classmethod
    def analyze(cls, strings: List[BinaryString]) -> Dict[str, Any]:
        """增强分析字符串

        Args:
            strings: 字符串列表

        Returns:
            字符串分析结果
        """
        result = {
            "categories": {},
            "interesting_strings": [],
            "potentially_sensitive": [],
            "external_references": [],
            "statistics": {"total_strings": len(strings), "avg_length": 0, "lang_distribution": {}},
        }

        if not strings:
            return result

        # 计算统计信息
        total_length = 0
        lang_count = {}

        for string in strings:
            # 统计计算
            total_length += len(string.value)

            # 尝试猜测语言
            lang = cls._guess_language(string.value)
            lang_count[lang] = lang_count.get(lang, 0) + 1

            # 分类字符串
            if not hasattr(string, "classification") or not string.classification:
                string.classification = classify_string(string.value)

            # 统计分类
            category = string.classification or "UNKNOWN"
            if category not in result["categories"]:
                result["categories"][category] = 0
            result["categories"][category] += 1

            # 检查是否是敏感信息
            if cls._is_sensitive(string.value, string.classification):
                result["potentially_sensitive"].append(
                    {"value": string.value, "classification": string.classification}
                )

            # 检查是否是有趣的字符串（包含特定模式）
            for pattern_name, pattern in cls.PATTERNS.items():
                if re.search(pattern, string.value):
                    result["interesting_strings"].append(
                        {
                            "value": string.value,
                            "pattern": pattern_name,
                            "classification": string.classification,
                        }
                    )
                    break

            # 检查外部引用
            if cls._is_external_reference(string.value):
                result["external_references"].append(
                    {"value": string.value, "type": cls._get_reference_type(string.value)}
                )

        # 完成统计计算
        if strings:
            result["statistics"]["avg_length"] = total_length / len(strings)
        result["statistics"]["lang_distribution"] = lang_count

        return result

    @staticmethod
    def _is_sensitive(value: str, classification: Optional[str]) -> bool:
        """检查字符串是否可能包含敏感信息

        Args:
            value: 字符串值
            classification: 字符串分类

        Returns:
            如果是敏感信息则返回True，否则返回False
        """
        sensitive_keywords = [
            "password",
            "passwd",
            "pwd",
            "secret",
            "credential",
            "api_key",
            "api key",
            "token",
            "auth",
            "private",
            "certificate",
        ]

        # 检查分类
        if classification and "CREDENTIAL" in classification:
            return True

        # 检查关键词
        for keyword in sensitive_keywords:
            if keyword in value.lower():
                return True

        # 检查可能的API密钥、令牌等
        if (
            re.search(r"[A-Za-z0-9_=-]{40,}", value)  # AWS密钥格式
            or re.search(r"[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}", value)  # JWT格式
            or re.search(r"(?:https?://[^/]+/)?[a-zA-Z0-9]{16,}", value)
        ):  # API端点+令牌
            return True

        return False

    @staticmethod
    def _is_external_reference(value: str) -> bool:
        """检查字符串是否是外部引用

        Args:
            value: 字符串值

        Returns:
            如果是外部引用则返回True，否则返回False
        """
        # URL
        if re.search(r"https?://[^\s/$.?#].[^\s]*", value):
            return True

        # 电子邮件
        if re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", value):
            return True

        # IP地址
        if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", value):
            return True

        # 域名
        if re.search(
            r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\b", value
        ):
            return True

        return False

    @staticmethod
    def _get_reference_type(value: str) -> str:
        """获取外部引用类型

        Args:
            value: 字符串值

        Returns:
            引用类型
        """
        if re.search(r"https?://[^\s/$.?#].[^\s]*", value):
            return "URL"

        if re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", value):
            return "EMAIL"

        if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", value):
            return "IP_ADDRESS"

        if re.search(
            r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\b", value
        ):
            return "DOMAIN"

        return "UNKNOWN"

    @staticmethod
    def _guess_language(value: str) -> str:
        """猜测字符串语言

        Args:
            value: 字符串值

        Returns:
            猜测的语言
        """
        # 非常简单的语言检测
        # 实际应用中可以使用更复杂的算法或库

        # 检查是否是代码片段
        code_indicators = [
            "function",
            "class",
            "import",
            "var ",
            "let ",
            "const ",
            "if ",
            "for ",
            "while ",
        ]
        for indicator in code_indicators:
            if indicator in value:
                return "CODE"

        # 检查是否是路径
        if "/" in value or "\\" in value:
            return "PATH"

        # 检查是否是XML/HTML
        if ("<" in value and ">" in value) or "<?xml" in value:
            return "MARKUP"

        # 检查是否是JSON
        if (value.startswith("{") and value.endswith("}")) or (
            value.startswith("[") and value.endswith("]")
        ):
            return "JSON"

        # 检查是否含有中文字符
        if re.search(r"[\u4e00-\u9fff]", value):
            return "CHINESE"

        # 检查是否含有日文字符
        if re.search(r"[\u3040-\u30ff]", value):
            return "JAPANESE"

        # 检查是否含有韩文字符
        if re.search(r"[\uac00-\ud7a3]", value):
            return "KOREAN"

        # 默认为英文
        return "ENGLISH"


class CompositeAnalyzer:
    """复合分析器，整合所有通用分析功能"""

    @classmethod
    def analyze(cls, analysis_result: BinaryAnalysisResult) -> Dict[str, Any]:
        """对二进制分析结果进行通用分析

        Args:
            analysis_result: 二进制分析结果

        Returns:
            通用分析结果
        """
        result = {}

        # 1. 安全评分分析
        security_score = SecurityScoreEvaluator.calculate_score(analysis_result)
        result["security_score"] = security_score

        # 2. 漏洞扫描
        vulnerabilities = VulnerabilityScanner.scan(analysis_result)
        result["vulnerabilities"] = vulnerabilities

        # 3. 不安全函数检测
        insecure_functions = InsecureFunctionDetector.detect(analysis_result)
        result["insecure_functions"] = insecure_functions

        # 4. 增强字符串分析
        string_analysis = StringAnalyzer.analyze(analysis_result.strings)
        result["string_analysis"] = string_analysis

        # 5. 计算风险摘要
        result["risk_summary"] = cls._calculate_risk_summary(
            security_score, vulnerabilities, insecure_functions
        )

        # 6. 生成建议
        result["recommendations"] = cls._generate_recommendations(
            analysis_result, security_score, vulnerabilities, insecure_functions
        )

        return result

    @staticmethod
    def _calculate_risk_summary(
        security_score: Dict[str, Any],
        vulnerabilities: List[Dict[str, Any]],
        insecure_functions: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """计算总体风险摘要

        Args:
            security_score: 安全评分信息
            vulnerabilities: 漏洞列表
            insecure_functions: 不安全函数列表

        Returns:
            风险摘要
        """
        # 统计严重级别
        severity_counts = {
            RISK_CRITICAL: 0,
            RISK_HIGH: 0,
            RISK_MEDIUM: 0,
            RISK_LOW: 0,
            RISK_NONE: 0,
        }

        # 计算漏洞严重级别分布
        for vuln in vulnerabilities:
            severity = vuln.get("severity", RISK_MEDIUM)
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        # 计算不安全函数严重级别分布
        for func in insecure_functions:
            risk = func.get("risk", RISK_MEDIUM)
            severity_counts[risk] = severity_counts.get(risk, 0) + 1

        # 确定总体风险等级
        overall_risk = security_score.get("risk_level", RISK_MEDIUM)

        # 如果存在严重漏洞，提升风险等级
        if severity_counts[RISK_CRITICAL] > 0:
            overall_risk = RISK_CRITICAL
        elif severity_counts[RISK_HIGH] > 0 and overall_risk != RISK_CRITICAL:
            overall_risk = RISK_HIGH

        return {
            "overall_risk": overall_risk,
            "vulnerabilities_count": len(vulnerabilities),
            "insecure_functions_count": len(insecure_functions),
            "severity_distribution": severity_counts,
            "security_score": security_score.get("score", 0),
        }

    @staticmethod
    def _generate_recommendations(
        analysis_result: BinaryAnalysisResult,
        security_score: Dict[str, Any],
        vulnerabilities: List[Dict[str, Any]],
        insecure_functions: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """生成安全建议

        Args:
            analysis_result: 二进制分析结果
            security_score: 安全评分信息
            vulnerabilities: 漏洞列表
            insecure_functions: 不安全函数列表

        Returns:
            建议列表
        """
        recommendations = []

        # 1. 保护机制缺失建议
        if "details" in security_score and "missing_protections" in security_score["details"]:
            missing = security_score["details"]["missing_protections"]
            if missing:
                for protection in missing:
                    if protection == "aslr":
                        recommendations.append(
                            {
                                "title": "启用地址空间布局随机化(ASLR)",
                                "description": "ASLR可以随机化内存地址，增加攻击者利用内存漏洞的难度",
                                "priority": "high",
                            }
                        )
                    elif protection == "dep":
                        recommendations.append(
                            {
                                "title": "启用数据执行保护(DEP/NX)",
                                "description": "DEP防止数据段被执行，有助于防止许多类型的缓冲区溢出攻击",
                                "priority": "high",
                            }
                        )
                    elif protection == "stack_canary":
                        recommendations.append(
                            {
                                "title": "启用栈保护技术",
                                "description": "栈保护有助于检测栈溢出攻击，防止函数返回地址被覆盖",
                                "priority": "high",
                            }
                        )
                    elif protection == "pie":
                        recommendations.append(
                            {
                                "title": "编译为位置无关可执行文件(PIE)",
                                "description": "PIE使代码在每次加载时使用不同的基地址，增强ASLR效果",
                                "priority": "medium",
                            }
                        )
                    elif protection == "relro":
                        recommendations.append(
                            {
                                "title": "启用重定位只读(RELRO)保护",
                                "description": "RELRO可以保护GOT表免受覆盖攻击",
                                "priority": "medium",
                            }
                        )

        # 2. 漏洞修复建议
        for vuln in vulnerabilities:
            recommendations.append(
                {
                    "title": f"修复{vuln['name']}漏洞 ({vuln['cve']})",
                    "description": f"{vuln['description']}. 建议查看参考链接获取详细修复指南。",
                    "reference": vuln["reference"],
                    "priority": "critical" if vuln["severity"] == RISK_CRITICAL else "high",
                }
            )

        # 3. 不安全函数替换建议
        insecure_func_seen = set()
        for func in insecure_functions:
            func_name = func["function"]
            if func_name in insecure_func_seen:
                continue

            insecure_func_seen.add(func_name)
            recommendations.append(
                {
                    "title": f"替换不安全函数 {func_name}",
                    "description": f"{func['description']}. 建议使用: {func['alternative']}",
                    "priority": "high" if func["risk"] in [RISK_HIGH, RISK_CRITICAL] else "medium",
                }
            )

        # 4. 一般安全建议
        binary_type = analysis_result.binary_info.binary_type

        # 根据二进制类型添加特定建议
        if binary_type == BinaryType.ELF:
            recommendations.append(
                {
                    "title": "考虑使用fortify_source增强源码保护",
                    "description": "通过使用-D_FORTIFY_SOURCE=2编译选项，许多标准库函数调用将进行额外的运行时检查",
                    "priority": "medium",
                }
            )
        elif binary_type == BinaryType.PE:
            recommendations.append(
                {
                    "title": "使用SafeSEH保护异常处理程序",
                    "description": "安全异常处理程序可防止利用异常处理机制进行攻击",
                    "priority": "medium",
                }
            )
        elif binary_type == BinaryType.MACHO:
            recommendations.append(
                {
                    "title": "限制应用程序权限",
                    "description": "检查并最小化应用所需的entitlements，遵循最小权限原则",
                    "priority": "medium",
                }
            )

        return recommendations


def analyze_binary(analysis_result: BinaryAnalysisResult) -> Dict[str, Any]:
    """对二进制分析结果进行统一通用分析

    Args:
        analysis_result: 二进制分析结果

    Returns:
        通用分析结果
    """
    return CompositeAnalyzer.analyze(analysis_result)
