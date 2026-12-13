#!/usr/bin/env python3
"""
安全规则引擎

负责应用iOS特定安全规则，执行安全检查。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import importlib
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any


# 配置日志
logger = logging.getLogger(__name__)


class SecurityRuleEngine:
    """安全规则引擎，应用iOS特定安全规则执行检查"""

    def __init__(self) -> None:
        """初始化安全规则引擎"""
        self.rules = self._load_rules()

    def _load_rules(self) -> Any:
        """
        加载安全规则

        返回:
            list: 规则列表
        """
        rules = []

        try:
            # 动态导入规则模块
            try:
                from .rules import get_rules

                rules = get_rules()
                logger.info(f"已加载 {len(rules)} 条安全规则")
            except ImportError:
                logger.warning("无法导入规则模块，使用内置规则")

                # 如果规则模块不可用，使用内置规则
                from .rules import SecurityRule

                # 数据存储安全规则
                rules.append(InsecureDataStorageRule())

                # 网络安全规则
                rules.append(InsecureNetworkConfigRule())

                # 加密实现规则
                rules.append(WeakCryptographyRule())

                logger.info(f"已加载 {len(rules)} 条内置安全规则")

            return rules

        except Exception as e:
            logger.error(f"加载安全规则时出错: {e}")
            return []

    def apply_rules(self, app_data: Any) -> Any:
        """
        应用安全规则

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 安全检查结果
        """
        if not app_data:
            logger.warning("应用数据为空，无法应用安全规则")
            return {}

        logger.info("应用安全规则")

        result = {
            "vulnerabilities": [],
            "passed_rules": [],
            "failed_rules": [],
            "issues_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        }

        try:
            # 应用每条规则
            for rule in self.rules:
                rule_result = rule.check(app_data)

                # 如果规则检查失败
                if rule_result.get("status") == "failed":
                    result["failed_rules"].append(rule.rule_id)

                    # 处理发现的问题
                    issues = rule_result.get("issues", [])
                    for issue in issues:
                        vulnerability = {
                            "rule_id": rule.rule_id,
                            "rule_name": rule.name,
                            "category": rule.category,
                            "severity": rule.severity,
                            "description": rule.description,
                            "issue_type": issue.get("type", ""),
                            "issue_description": issue.get("description", ""),
                            "evidence": issue.get("evidence", ""),
                            "recommendation": issue.get("recommendation", ""),
                        }

                        result["vulnerabilities"].append(vulnerability)

                        # 更新按严重性统计
                        severity = rule.severity.lower()
                        if severity in result["issues_by_severity"]:
                            result["issues_by_severity"][severity] += 1
                else:
                    result["passed_rules"].append(rule.rule_id)

            # 计算统计信息
            result["stats"] = {
                "total_rules": len(self.rules),
                "passed_rules_count": len(result["passed_rules"]),
                "failed_rules_count": len(result["failed_rules"]),
                "vulnerabilities_count": len(result["vulnerabilities"]),
            }

            # 计算总体安全评分
            result["security_score"] = self._calculate_security_score(result)

            return result

        except Exception as e:
            logger.error(f"应用安全规则时出错: {e}")
            return {"error": str(e)}

    def check_data_storage_security(self, app_data: Any) -> Any:
        """
        检查数据存储安全

        参数:
            app_data (dict): 应用分析数据

        返回:
            list: 安全问题列表
        """
        issues = []

        try:
            # 提取元数据和资源数据
            metadata = app_data.get("metadata", {})
            resources = app_data.get("resources", {})

            # 检查是否在 NSUserDefaults 中存储敏感数据
            # 注意：这需要动态分析或代码分析支持

            # 检查是否有未加密的数据库文件
            sensitive_files = resources.get("sensitive_files", [])
            for file_info in sensitive_files:
                if file_info.get("type") == "database":
                    # 简化版：假设所有数据库文件都应该加密
                    issues.append(
                        {
                            "type": "unencrypted_database",
                            "path": file_info.get("path", ""),
                            "description": "发现可能未加密的数据库文件",
                            "recommendation": "使用SQLCipher或其他方式加密敏感数据库",
                        }
                    )

            # 检查钥匙串使用
            # 需要代码分析支持

            # 检查文件保护级别
            # 需要更深入的分析

            return issues

        except Exception as e:
            logger.error(f"检查数据存储安全时出错: {e}")
            return []

    def check_network_security(self, app_data: Any) -> Any:
        """
        检查网络安全

        参数:
            app_data (dict): 应用分析数据

        返回:
            list: 安全问题列表
        """
        issues = []

        try:
            # 提取元数据
            metadata = app_data.get("metadata", {})

            # 检查ATS配置
            ats_config = metadata.get("AppTransportSecurity", {})

            # 检查是否允许任意加载
            if ats_config.get("NSAllowsArbitraryLoads", False):
                issues.append(
                    {
                        "type": "ats_disabled",
                        "description": "应用已禁用App Transport Security (ATS)",
                        "evidence": "NSAllowsArbitraryLoads设置为True",
                        "recommendation": "启用ATS并使用HTTPS进行所有网络通信",
                    }
                )

            # 检查是否允许在WebView中任意加载
            if ats_config.get("NSAllowsArbitraryLoadsInWebContent", False):
                issues.append(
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
                    issues.append(
                        {
                            "type": "ats_exception_domain",
                            "description": f"应用为 {domain} 禁用了ATS",
                            "evidence": f"域名 {domain} 配置为NSExceptionAllowsInsecureHTTPLoads=True",
                            "recommendation": "为所有域名启用ATS，确保使用HTTPS",
                        }
                    )

            # 检查SSL固定
            # 需要代码分析支持

            # 检查证书验证
            # 需要代码分析支持

            return issues

        except Exception as e:
            logger.error(f"检查网络安全时出错: {e}")
            return []

    def check_cryptography_implementation(self, app_data: Any) -> Any:
        """
        检查加密实现

        参数:
            app_data (dict): 应用分析数据

        返回:
            list: 安全问题列表
        """
        issues = []

        try:
            # 提取代码数据
            code_data = app_data.get("code", {})
            binary_data = app_data.get("binary", {})

            # 检查是否使用弱加密算法
            # 需要代码或二进制分析支持

            # 检查是否使用弱随机数生成器
            # 需要代码分析支持

            # 检查不安全的密钥管理
            # 需要代码和资源分析支持

            # 简单版本：检查是否使用已知的弱密码学API
            symbols = binary_data.get("symbols", {}).get("symbols", {})
            external_symbols = symbols.get("external", [])

            weak_crypto_apis = [
                "kCCAlgorithmDES",
                "kCCAlgorithm3DES",
                "kCCAlgorithmRC2",
                "kCCAlgorithmRC4",
                "kCCOptionECBMode",
                "MD5",
                "CC_MD5",
                "SHA1",
                "CC_SHA1",
            ]

            found_weak_apis = [
                api for api in weak_crypto_apis if any(api in symbol for symbol in external_symbols)
            ]

            if found_weak_apis:
                issues.append(
                    {
                        "type": "weak_cryptography",
                        "description": "应用使用了不安全的加密算法或模式",
                        "evidence": f"发现以下弱加密API: {', '.join(found_weak_apis)}",
                        "recommendation": "使用强加密算法如AES-256-GCM和SHA-256或更高",
                    }
                )

            return issues

        except Exception as e:
            logger.error(f"检查加密实现时出错: {e}")
            return []

    def _calculate_security_score(self, result: Any) -> int:
        """计算总体安全评分"""
        try:
            # 获取不同严重性的问题数量
            critical = result["issues_by_severity"]["critical"]
            high = result["issues_by_severity"]["high"]
            medium = result["issues_by_severity"]["medium"]
            low = result["issues_by_severity"]["low"]

            # 计算通过的规则比例
            total_rules = result["stats"]["total_rules"]
            passed_rules = result["stats"]["passed_rules_count"]

            if total_rules == 0:
                return 100  # 没有规则，默认满分

            # 基础分数：通过的规则比例
            base_score = (passed_rules / total_rules) * 100

            # 减分：根据问题严重性
            penalty = critical * 15 + high * 10 + medium * 5 + low * 2

            # 确保最终分数在0-100之间
            final_score = max(0, min(100, base_score - penalty))

            return round(final_score, 1)

        except Exception as e:
            logger.error(f"计算安全评分时出错: {e}")
            return 0


class InsecureDataStorageRule:
    """检查不安全的数据存储实践"""

    def __init__(self) -> None:
        """初始化规则"""
        self.rule_id = "IOS-SEC-STORAGE-001"
        self.name = "Insecure Data Storage"
        self.description = "检查应用是否通过不安全的方式存储敏感数据"
        self.severity = "high"
        self.category = "data_storage"

    def check(self, app_data: Any) -> Any:
        """
        执行规则检查

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 检查结果
        """
        results = {"status": "passed", "issues": []}

        # 检查是否有未加密的数据库文件
        resources = app_data.get("resources", {})
        sensitive_files = resources.get("sensitive_files", [])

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

        # 检查敏感内容
        sensitive_content = resources.get("potential_sensitive_content", [])

        for content in sensitive_content:
            if (
                "password" in content.get("pattern", "").lower()
                or "key" in content.get("pattern", "").lower()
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

        return results


class InsecureNetworkConfigRule:
    """检查不安全的网络配置"""

    def __init__(self) -> None:
        """初始化规则"""
        self.rule_id = "IOS-SEC-NETWORK-001"
        self.name = "Insecure Network Configuration"
        self.description = "检查应用是否有不安全的网络通信配置"
        self.severity = "medium"
        self.category = "network"

    def check(self, app_data: Any) -> Any:
        """
        执行规则检查

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 检查结果
        """
        results = {"status": "passed", "issues": []}

        # 提取元数据
        metadata = app_data.get("metadata", {})

        # 检查ATS配置
        if "raw_data" in metadata:
            ats_config = metadata["raw_data"].get("NSAppTransportSecurity", {})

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

        return results


class WeakCryptographyRule:
    """检查弱加密实现"""

    def __init__(self) -> None:
        """初始化规则"""
        self.rule_id = "IOS-SEC-CRYPTO-001"
        self.name = "Weak Cryptography"
        self.description = "检查应用是否使用了弱加密算法或不安全的加密实现"
        self.severity = "high"
        self.category = "cryptography"

    def check(self, app_data: Any) -> Any:
        """
        执行规则检查

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 检查结果
        """
        results = {"status": "passed", "issues": []}

        # 提取二进制数据
        binary_data = app_data.get("binary", {})

        # 检查是否使用弱加密算法
        if "symbols" in binary_data:
            symbols = binary_data["symbols"].get("symbols", {})
            external_symbols = symbols.get("external", [])

            weak_crypto_apis = [
                "kCCAlgorithmDES",
                "kCCAlgorithm3DES",
                "kCCAlgorithmRC2",
                "kCCAlgorithmRC4",
                "kCCOptionECBMode",
                "MD5",
                "CC_MD5",
                "SHA1",
                "CC_SHA1",
            ]

            found_weak_apis = []
            for api in weak_crypto_apis:
                for symbol in external_symbols:
                    if api in symbol:
                        found_weak_apis.append(api)
                        break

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

        return results
