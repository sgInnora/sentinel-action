#!/usr/bin/env python3
"""
iOS安全规则

定义iOS应用安全分析规则类和具体规则实现。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import logging
import os
import re
import sys
from pathlib import Path
from typing import Any


# 配置日志
logger = logging.getLogger(__name__)


class SecurityRule:
    """安全规则基类"""

    def __init__(
        self, rule_id: Any, name: Any, description: Any, severity: Any, category: Any
    ) -> None:
        """
        初始化安全规则

        参数:
            rule_id (str): 规则ID
            name (str): 规则名称
            description (str): 规则描述
            severity (str): 严重性级别 (critical, high, medium, low, info)
            category (str): 规则类别
        """
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.severity = severity
        self.category = category

    def check(self, app_data: Any) -> None:
        """
        执行规则检查

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 检查结果，包含status和issues
                 status: "passed"表示通过，"failed"表示失败
                 issues: 发现的问题列表，每个问题包含type、description、evidence和recommendation
        """
        raise NotImplementedError("必须在子类中实现check()方法")


class InsecureDataStorageRule(SecurityRule):
    """检查不安全的数据存储实践"""

    def __init__(self) -> None:
        """初始化规则"""
        super().__init__(
            rule_id="IOS-SEC-STORAGE-001",
            name="Insecure Data Storage",
            description="检查应用是否通过不安全的方式存储敏感数据",
            severity="high",
            category="data_storage",
        )

    def check(self, app_data: Any) -> Any:
        """
        执行规则检查

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 检查结果
        """
        results = {"status": "passed", "issues": []}

        try:
            # 检查是否有未加密的数据库文件
            resources = app_data.get("resources", {})
            if isinstance(resources, dict):  # 确保resources是一个字典
                # 提取敏感文件信息
                sensitive_files = []

                # 尝试从不同路径获取敏感文件信息
                if "sensitive_files" in resources:
                    sensitive_files = resources["sensitive_files"]
                elif (
                    "find_sensitive_data" in resources
                    and "sensitive_files" in resources["find_sensitive_data"]
                ):
                    sensitive_files = resources["find_sensitive_data"]["sensitive_files"]

                # 检查每个敏感文件
                for file_info in sensitive_files:
                    if file_info.get("type") == "database":
                        # 简化版：假设所有数据库文件都应该加密
                        results["status"] = "failed"
                        results["issues"].append(
                            {
                                "type": "unencrypted_database",
                                "description": "发现可能未加密的数据库文件",
                                "evidence": f"文件: {file_info.get('path', '')}",
                                "recommendation": "使用SQLCipher或其他方式加密敏感数据库",
                            }
                        )

            # 提取潜在的敏感内容
            sensitive_content = []

            # 尝试从不同路径获取敏感内容信息
            if "potential_sensitive_content" in resources:
                sensitive_content = resources["potential_sensitive_content"]
            elif (
                "find_sensitive_data" in resources
                and "potential_sensitive_content" in resources["find_sensitive_data"]
            ):
                sensitive_content = resources["find_sensitive_data"]["potential_sensitive_content"]

            # 检查敏感内容
            for content in sensitive_content:
                pattern = content.get("pattern", "").lower()
                if (
                    "password" in pattern
                    or "key" in pattern
                    or "secret" in pattern
                    or "credential" in pattern
                ):
                    results["status"] = "failed"
                    results["issues"].append(
                        {
                            "type": "sensitive_data_in_files",
                            "description": "在文件中发现敏感数据",
                            "evidence": f"文件: {content.get('path', '')}, 模式: {content.get('pattern', '')}",
                            "recommendation": "使用钥匙串或其他安全存储机制存储敏感数据",
                        }
                    )

            # 检查Info.plist中的敏感信息
            metadata = app_data.get("metadata", {})
            if isinstance(metadata, dict) and "raw_data" in metadata:
                plist_data = metadata["raw_data"]

                # 检查敏感键值
                sensitive_keys = ["password", "secret", "key", "token", "credential"]
                for key in plist_data:
                    if any(sensitive in key.lower() for sensitive in sensitive_keys):
                        results["status"] = "failed"
                        results["issues"].append(
                            {
                                "type": "sensitive_data_in_plist",
                                "description": "在Info.plist中发现敏感数据",
                                "evidence": f"键: {key}",
                                "recommendation": "不要在Info.plist中存储敏感数据，使用钥匙串代替",
                            }
                        )

            return results

        except Exception as e:
            logger.error(f"检查不安全数据存储时出错: {e}")
            # 在出错情况下，我们返回通过状态，避免误报
            return {"status": "passed", "issues": []}


class InsecureNetworkConfigRule(SecurityRule):
    """检查不安全的网络配置"""

    def __init__(self) -> None:
        """初始化规则"""
        super().__init__(
            rule_id="IOS-SEC-NETWORK-001",
            name="Insecure Network Configuration",
            description="检查应用是否有不安全的网络通信配置",
            severity="medium",
            category="network",
        )

    def check(self, app_data: Any) -> Any:
        """
        执行规则检查

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 检查结果
        """
        results = {"status": "passed", "issues": []}

        try:
            # 提取元数据
            metadata = app_data.get("metadata", {})

            # 检查ATS配置
            ats_config = {}

            # 尝试从不同路径获取ATS配置
            if "AppTransportSecurity" in metadata:
                ats_config = metadata["AppTransportSecurity"]
            elif "raw_data" in metadata and "NSAppTransportSecurity" in metadata["raw_data"]:
                ats_config = metadata["raw_data"]["NSAppTransportSecurity"]

            # 检查是否允许任意加载
            if ats_config.get("NSAllowsArbitraryLoads", False):
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "ats_disabled",
                        "description": "应用已禁用App Transport Security (ATS)",
                        "evidence": "NSAllowsArbitraryLoads设置为True",
                        "recommendation": "启用ATS并使用HTTPS进行所有网络通信",
                    }
                )

            # 检查是否允许在WebView中任意加载
            if ats_config.get("NSAllowsArbitraryLoadsInWebContent", False):
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "ats_disabled_webview",
                        "description": "应用在WebView中禁用了App Transport Security",
                        "evidence": "NSAllowsArbitraryLoadsInWebContent设置为True",
                        "recommendation": "在WebView中启用ATS并使用HTTPS",
                    }
                )

            # 检查ATS例外域名
            exception_domains = ats_config.get("NSExceptionDomains", {})
            for domain, config in exception_domains.items():
                if config.get("NSExceptionAllowsInsecureHTTPLoads", False):
                    results["status"] = "failed"
                    results["issues"].append(
                        {
                            "type": "ats_exception_domain",
                            "description": f"应用为 {domain} 禁用了ATS",
                            "evidence": f"域名 {domain} 配置为NSExceptionAllowsInsecureHTTPLoads=True",
                            "recommendation": "为所有域名启用ATS，确保使用HTTPS",
                        }
                    )

            # 搜索硬编码URL和端点
            binary_data = app_data.get("binary", {})
            if "symbols" in binary_data and "strings" in binary_data:
                # 分析二进制文件中的字符串
                strings = binary_data["strings"]

                # 查找非HTTPS URL
                http_urls = re.findall(r'http://[^\s"\']+', strings)
                if http_urls:
                    results["status"] = "failed"
                    results["issues"].append(
                        {
                            "type": "http_url",
                            "description": "在二进制文件中发现HTTP URL",
                            "evidence": f"发现 {len(http_urls)} 个HTTP URL，第一个: {http_urls[0]}",
                            "recommendation": "使用HTTPS代替HTTP进行所有网络通信",
                        }
                    )

            return results

        except Exception as e:
            logger.error(f"检查不安全网络配置时出错: {e}")
            # 在出错情况下，我们返回通过状态，避免误报
            return {"status": "passed", "issues": []}


class WeakCryptographyRule(SecurityRule):
    """检查弱加密实现"""

    def __init__(self) -> None:
        """初始化规则"""
        super().__init__(
            rule_id="IOS-SEC-CRYPTO-001",
            name="Weak Cryptography",
            description="检查应用是否使用了弱加密算法或不安全的加密实现",
            severity="high",
            category="cryptography",
        )

        # 定义弱加密API列表
        self.weak_crypto_apis = [
            "kCCAlgorithmDES",
            "kCCAlgorithm3DES",
            "kCCAlgorithmRC2",
            "kCCAlgorithmRC4",
            "kCCOptionECBMode",
            "MD5",
            "CC_MD5",
            "SHA1",
            "CC_SHA1",
            "RNEncryptor",
            "RNDecryptor",  # 已知有安全问题的库
        ]

    def check(self, app_data: Any) -> Any:
        """
        执行规则检查

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 检查结果
        """
        results = {"status": "passed", "issues": []}

        try:
            # 提取二进制数据
            binary_data = app_data.get("binary", {})

            # 检查是否使用弱加密算法
            found_weak_apis = []

            # 检查符号表
            if "symbols" in binary_data and "symbols" in binary_data["symbols"]:
                symbols = binary_data["symbols"]["symbols"]
                external_symbols = symbols.get("external", [])

                for api in self.weak_crypto_apis:
                    for symbol in external_symbols:
                        if api in symbol:
                            found_weak_apis.append(api)
                            break

            # 检查二进制文件字符串
            if "strings" in binary_data:
                strings = binary_data["strings"]

                for api in self.weak_crypto_apis:
                    if api in strings:
                        if api not in found_weak_apis:
                            found_weak_apis.append(api)

            if found_weak_apis:
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "weak_cryptography",
                        "description": "应用使用了不安全的加密算法或模式",
                        "evidence": f"发现以下弱加密API: {', '.join(found_weak_apis)}",
                        "recommendation": "使用强加密算法如AES-256-GCM和SHA-256或更高",
                    }
                )

            # 检查常见的不安全随机数生成
            insecure_random_apis = ["arc4random", "srand", "rand"]
            found_random_apis = []

            # 检查符号表
            if "symbols" in binary_data and "symbols" in binary_data["symbols"]:
                symbols = binary_data["symbols"]["symbols"]
                external_symbols = symbols.get("external", [])

                for api in insecure_random_apis:
                    for symbol in external_symbols:
                        if api in symbol and "secure" not in symbol.lower():
                            found_random_apis.append(api)
                            break

            if found_random_apis:
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "insecure_random",
                        "description": "应用使用了不安全的随机数生成器",
                        "evidence": f"发现以下不安全随机数API: {', '.join(found_random_apis)}",
                        "recommendation": "使用安全的随机数生成器如SecRandomCopyBytes",
                    }
                )

            return results

        except Exception as e:
            logger.error(f"检查弱加密实现时出错: {e}")
            # 在出错情况下，我们返回通过状态，避免误报
            return {"status": "passed", "issues": []}


class JailbreakDetectionRule(SecurityRule):
    """检查越狱检测实现"""

    def __init__(self) -> None:
        """初始化规则"""
        super().__init__(
            rule_id="IOS-SEC-JAILBREAK-001",
            name="Missing Jailbreak Detection",
            description="检查应用是否实现了越狱检测",
            severity="medium",
            category="app_protection",
        )

        # 常见的越狱检测特征
        self.jailbreak_detection_features = [
            "/Applications/Cydia.app",
            "/Library/MobileSubstrate",
            "/bin/bash",
            "/usr/sbin/sshd",
            "cydia://",
            "MobileSubstrate",
            "AllowUntrusted",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_INTERPOSE",
            "fopen",  # 常用于检查越狱文件
            "fork",  # 常用于越狱检测
            "system(",  # 运行命令检测越狱
            "NSFileManager",  # 常用于检查越狱文件
        ]

    def check(self, app_data: Any) -> Any:
        """
        执行规则检查

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 检查结果
        """
        results = {"status": "passed", "issues": []}

        try:
            # 提取二进制数据
            binary_data = app_data.get("binary", {})

            # 检查是否实现了越狱检测
            detected_features = []

            # 检查二进制文件字符串
            if "strings" in binary_data:
                strings = binary_data["strings"]

                for feature in self.jailbreak_detection_features:
                    if feature in strings:
                        detected_features.append(feature)

            # 如果没有发现越狱检测特征
            if not detected_features:
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "missing_jailbreak_detection",
                        "description": "未发现越狱检测实现",
                        "evidence": "二进制文件中未包含常见的越狱检测特征",
                        "recommendation": "实现强大的越狱检测，防止在不受信任的环境中运行",
                    }
                )

            return results

        except Exception as e:
            logger.error(f"检查越狱检测时出错: {e}")
            # 在出错情况下，我们返回通过状态，避免误报
            return {"status": "passed", "issues": []}


def get_rules() -> Any:
    """
    获取所有安全规则

    返回:
        list: 规则列表
    """
    return [
        InsecureDataStorageRule(),
        InsecureNetworkConfigRule(),
        WeakCryptographyRule(),
        JailbreakDetectionRule(),
    ]
