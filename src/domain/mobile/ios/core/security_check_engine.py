#!/usr/bin/env python3

"""
iOS安全检查引擎

实现针对iOS应用的安全检查规则，检测常见安全问题，
提供可扩展的规则系统和详细分析报告。

作者: Claude
日期: 2025-04-30
"""

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Set, Tuple


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ios_security_checker")


class SecurityCheckEngine:
    """
    iOS安全检查引擎

    实现针对iOS应用的安全检查规则，检测常见安全问题和漏洞。
    提供可扩展的规则系统，生成详细的安全分析报告。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化安全检查引擎

        Args:
            config: 配置字典，支持以下选项:
                - rule_severity_threshold: 规则严重性阈值
                - custom_rules_path: 自定义规则路径
                - dynamic_analysis: 是否执行动态分析
                - search_patterns_path: 搜索模式路径
                - report_format: 报告格式(json/text)
        """
        self.config = config or {}
        self.initialized = False
        self.rules = []

        # 规则严重性阈值
        self.severity_threshold = self.config.get("rule_severity_threshold", "low")

        # 是否执行动态分析
        self.dynamic_analysis = self.config.get("dynamic_analysis", False)

        # 自定义规则路径
        self.custom_rules_path = self.config.get("custom_rules_path")

        # 搜索模式路径
        self.search_patterns_path = self.config.get("search_patterns_path")

        # 报告格式
        self.report_format = self.config.get("report_format", "json")

        # 搜索模式
        self.search_patterns = {}

    def initialize(self) -> bool:
        """
        初始化安全检查引擎

        Returns:
            初始化是否成功
        """
        # 加载安全检查规则
        self._load_rules()

        # 加载自定义规则
        if self.custom_rules_path and os.path.exists(self.custom_rules_path):
            self._load_custom_rules(self.custom_rules_path)

        # 加载搜索模式
        self._load_search_patterns()

        self.initialized = True
        logger.info("安全检查引擎初始化完成")
        return True

    def _load_rules(self) -> None:
        """加载安全检查规则"""
        # 安全规则
        self.rules = [
            {
                "id": "IOS-SEC-001",
                "name": "越狱检测缺失",
                "description": "应用未实现越狱检测，可能在越狱设备上运行时存在风险",
                "check": self._check_jailbreak_detection,
                "severity": "high",
                "category": "ANTI_TAMPERING",
                "cwe": "CWE-693",
            },
            {
                "id": "IOS-SEC-002",
                "name": "不安全的数据存储",
                "description": "应用可能以不安全的方式存储敏感数据",
                "check": self._check_insecure_data_storage,
                "severity": "high",
                "category": "DATA_STORAGE",
                "cwe": "CWE-312",
            },
            {
                "id": "IOS-SEC-003",
                "name": "不安全的网络通信",
                "description": "应用存在不安全的网络通信，可能导致数据泄露",
                "check": self._check_insecure_communication,
                "severity": "high",
                "category": "NETWORK_SECURITY",
                "cwe": "CWE-319",
            },
            {
                "id": "IOS-SEC-004",
                "name": "弱加密实现",
                "description": "应用使用弱加密算法或不安全的加密实现",
                "check": self._check_weak_crypto,
                "severity": "high",
                "category": "CRYPTOGRAPHY",
                "cwe": "CWE-327",
            },
            {
                "id": "IOS-SEC-005",
                "name": "不安全的认证机制",
                "description": "应用实现的认证机制存在安全缺陷",
                "check": self._check_insecure_auth,
                "severity": "high",
                "category": "AUTHENTICATION",
                "cwe": "CWE-287",
            },
            {
                "id": "IOS-SEC-006",
                "name": "客户端数据注入",
                "description": "应用可能存在数据注入漏洞",
                "check": self._check_client_side_injection,
                "severity": "medium",
                "category": "INPUT_VALIDATION",
                "cwe": "CWE-74",
            },
            {
                "id": "IOS-SEC-007",
                "name": "敏感信息泄露",
                "description": "应用代码或配置中可能包含敏感信息",
                "check": self._check_sensitive_info_leakage,
                "severity": "high",
                "category": "INFORMATION_LEAKAGE",
                "cwe": "CWE-200",
            },
            {
                "id": "IOS-SEC-008",
                "name": "不安全的WebView配置",
                "description": "WebView配置不安全，可能允许执行不可信的JavaScript",
                "check": self._check_insecure_webview,
                "severity": "medium",
                "category": "WEB_SECURITY",
                "cwe": "CWE-749",
            },
            {
                "id": "IOS-SEC-009",
                "name": "日志泄露",
                "description": "应用可能在日志中记录敏感信息",
                "check": self._check_log_leakage,
                "severity": "low",
                "category": "INFORMATION_LEAKAGE",
                "cwe": "CWE-532",
            },
            {
                "id": "IOS-SEC-010",
                "name": "二进制保护不足",
                "description": "二进制文件缺乏足够的保护措施",
                "check": self._check_binary_protections,
                "severity": "medium",
                "category": "BINARY_PROTECTION",
                "cwe": "CWE-656",
            },
            {
                "id": "IOS-SEC-011",
                "name": "键盘缓存风险",
                "description": "敏感输入字段可能被键盘缓存",
                "check": self._check_keyboard_cache,
                "severity": "low",
                "category": "DATA_LEAKAGE",
                "cwe": "CWE-524",
            },
            {
                "id": "IOS-SEC-012",
                "name": "剪贴板敏感数据风险",
                "description": "应用可能允许敏感数据复制到剪贴板",
                "check": self._check_clipboard_risks,
                "severity": "low",
                "category": "DATA_LEAKAGE",
                "cwe": "CWE-524",
            },
            {
                "id": "IOS-SEC-013",
                "name": "证书固定缺失",
                "description": "应用未实现证书固定，可能易于中间人攻击",
                "check": self._check_cert_pinning,
                "severity": "medium",
                "category": "NETWORK_SECURITY",
                "cwe": "CWE-295",
            },
            {
                "id": "IOS-SEC-014",
                "name": "敏感数据缓存",
                "description": "应用可能在缓存中存储敏感数据",
                "check": self._check_sensitive_data_caching,
                "severity": "medium",
                "category": "DATA_STORAGE",
                "cwe": "CWE-524",
            },
            {
                "id": "IOS-SEC-015",
                "name": "缺乏快照保护",
                "description": "应用未保护App切换时的屏幕快照",
                "check": self._check_snapshot_protection,
                "severity": "low",
                "category": "DATA_LEAKAGE",
                "cwe": "CWE-200",
            },
        ]

        # 动态分析规则 - 仅在启用动态分析时加载
        if self.dynamic_analysis:
            dynamic_rules = [
                {
                    "id": "IOS-SEC-D01",
                    "name": "运行时越狱检测绕过",
                    "description": "应用的越狱检测可能被动态绕过",
                    "check": self._check_dynamic_jailbreak_bypass,
                    "severity": "high",
                    "category": "ANTI_TAMPERING",
                    "cwe": "CWE-693",
                },
                {
                    "id": "IOS-SEC-D02",
                    "name": "运行时敏感数据暴露",
                    "description": "敏感数据可能在运行时内存中以明文形式存在",
                    "check": self._check_dynamic_sensitive_data,
                    "severity": "high",
                    "category": "DATA_LEAKAGE",
                    "cwe": "CWE-316",
                },
            ]

            self.rules.extend(dynamic_rules)

        logger.info(f"已加载 {len(self.rules)} 条安全检查规则")

    def _load_custom_rules(self, rules_path: str) -> None:
        """
        加载自定义规则

        Args:
            rules_path: 自定义规则文件路径
        """
        try:
            with open(rules_path, encoding="utf-8") as f:
                custom_rules = json.load(f)

            if not isinstance(custom_rules, list):
                logger.error("自定义规则必须是数组格式")
                return

            # 验证和加载规则
            valid_rules = []
            for rule in custom_rules:
                if "id" in rule and "name" in rule and "check" in rule and "severity" in rule:
                    # 注意: 这里实际上不能加载外部函数，所以此处仅为示例
                    # 实际实现需要更复杂的规则引擎或函数注册机制
                    if "check_function" in rule:
                        rule["check"] = getattr(self, rule["check_function"], None)
                        if rule["check"]:
                            valid_rules.append(rule)
                    else:
                        logger.warning(f"跳过规则 {rule['id']}: 未提供有效的检查函数")

            self.rules.extend(valid_rules)
            logger.info(f"从 {rules_path} 加载了 {len(valid_rules)} 条自定义规则")

        except Exception as e:
            logger.error(f"加载自定义规则失败: {e}")

    def _load_search_patterns(self) -> None:
        """加载搜索模式"""
        # 默认搜索模式
        self.search_patterns = {
            "jailbreak_detection": [
                r"(?i)jail[\s\-\.\_]?break",
                r"(?i)cydia",
                r"(?i)substrate",
                r"/Applications/Cydia\.app",
                r"/Library/MobileSubstrate",
                r"canOpenURL.*cydia",
            ],
            "weak_crypto": [
                r"(?i)DES",
                r"(?i)RC4",
                r"(?i)MD5",
                r"(?i)SHA1",
                r"kCCAlgorithm3DES",
                r"kCCAlgorithmDES",
                r"kCCAlgorithmRC4",
                r"kCCOptionECBMode",
            ],
            "hardcoded_credentials": [
                r"(?i)password\s*=\s*[\"\'](.*?)[\"\']",
                r"(?i)username\s*=\s*[\"\'](.*?)[\"\']",
                r"(?i)api[_\-\s]*key\s*=\s*[\"\'](.*?)[\"\']",
                r"(?i)secret[_\-\s]*key\s*=\s*[\"\'](.*?)[\"\']",
                r"(?i)auth[_\-\s]*token\s*=\s*[\"\'](.*?)[\"\']",
            ],
            "insecure_webview": [
                r"(?i)setJavaScriptEnabled\s*\(\s*true\s*\)",
                r"(?i)setAllowFileAccess\s*\(\s*true\s*\)",
                r"(?i)setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)",
                r"(?i)setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)",
            ],
            "logging": [
                r"(?i)NSLog\s*\(\s*@",
                r"(?i)println\s*\(\s*\"",
                r"(?i)print\s*\(\s*\"",
                r"(?i)log\s*\.\s*d\s*\(",
                r"(?i)log\s*\.\s*i\s*\(",
                r"(?i)log\s*\.\s*v\s*\(",
                r"(?i)logger\s*\.\s*debug\s*\(",
            ],
            "insecure_ssl": [
                r"(?i)allowsAnyHTTPSCertificate",
                r"(?i)continueWithoutCredentialForAuthenticationChallenge",
                r"(?i)setValidatesSecureCertificate\s*\(\s*false\s*\)",
                r"(?i)kSecTrustResultProceed",
                r"(?i)CERT_VERIFY_NONE",
            ],
            "insecure_storage": [
                r"(?i)NSUserDefaults\s+standardUserDefaults",
                r"(?i)sharedPreferences",
                r"(?i)kSecAttrAccessibleAlways",
                r"(?i)NSData\s+dataWithContentsOfFile",
            ],
            "cert_pinning": [
                r"(?i)SSLPinning",
                r"(?i)certificatePinning",
                r"(?i)pubKeyPinning",
                r"(?i)pinnedCertificateData",
                r"(?i)SecTrustEvaluate",
            ],
        }

        # 从自定义路径加载搜索模式
        if self.search_patterns_path and os.path.exists(self.search_patterns_path):
            try:
                with open(self.search_patterns_path, encoding="utf-8") as f:
                    custom_patterns = json.load(f)

                # 合并自定义模式
                for category, patterns in custom_patterns.items():
                    if category in self.search_patterns:
                        self.search_patterns[category].extend(patterns)
                    else:
                        self.search_patterns[category] = patterns

                logger.info(f"从 {self.search_patterns_path} 加载了自定义搜索模式")
            except Exception as e:
                logger.error(f"加载自定义搜索模式失败: {e}")

    def check_app(
        self, app_dir: str, info_plist_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        检查iOS应用安全问题

        Args:
            app_dir: 应用目录
            info_plist_path: Info.plist文件路径
            options: 检查选项

        Returns:
            安全检查结果
        """
        if not self.initialized:
            self.initialize()

        logger.info("检查iOS应用安全问题")
        options = options or {}

        # 提取分析深度
        analysis_depth = options.get("depth", "standard")
        advanced_checks = options.get("advanced_checks", True)

        # 准备基本分析环境
        app_name = os.path.basename(app_dir).replace(".app", "")
        executable_path = self._find_executable(app_dir)

        # 基本信息收集
        analysis_info = {
            "app_name": app_name,
            "app_dir": app_dir,
            "executable": executable_path,
            "depth": analysis_depth,
            "advanced_checks": advanced_checks,
        }

        # 检查结果
        security_results = {
            "findings": [],
            "metadata": {"analysis_info": analysis_info, "summary": {}},
        }

        # 应用所有规则
        for rule in self.rules:
            # 检查规则严重性是否达到阈值
            if self._severity_level(rule["severity"]) >= self._severity_level(
                self.severity_threshold
            ):
                try:
                    # 检查是否应跳过基于深度的规则
                    if analysis_depth == "basic" and rule.get("requires_depth") in [
                        "standard",
                        "deep",
                    ]:
                        continue
                    if analysis_depth == "standard" and rule.get("requires_depth") == "deep":
                        continue

                    # 执行规则检查
                    finding = rule["check"](app_dir, executable_path, info_plist_path)
                    if finding:
                        # 构建标准格式的发现结果
                        standard_finding = {
                            "id": rule["id"],
                            "title": rule["name"],
                            "description": finding.get("description", rule.get("description", "")),
                            "severity": rule["severity"],
                            "category": rule.get("category", "GENERAL"),
                            "cwe": rule.get("cwe", ""),
                            "locations": finding.get("locations", []),
                            "evidence": finding.get("evidence", {}),
                            "recommendation": finding.get("recommendation", ""),
                        }

                        security_results["findings"].append(standard_finding)
                except Exception as e:
                    logger.error(f"执行规则 {rule['id']} 时出错: {e}")

        # 添加汇总信息
        security_results["metadata"]["summary"] = self._generate_summary(
            security_results["findings"]
        )

        return security_results

    def _severity_level(self, severity: str) -> int:
        """
        获取严重性等级数值

        Args:
            severity: 严重性描述

        Returns:
            严重性等级数值
        """
        levels = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        return levels.get(severity.lower(), 0)

    def _generate_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        生成结果摘要

        Args:
            findings: 发现列表

        Returns:
            摘要信息
        """
        # 按严重级别统计
        severity_count = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        # 按类别统计
        category_count = {}

        for finding in findings:
            # 更新严重级别计数
            severity = finding.get("severity", "info").lower()
            if severity in severity_count:
                severity_count[severity] += 1

            # 更新类别计数
            category = finding.get("category", "GENERAL")
            if category in category_count:
                category_count[category] += 1
            else:
                category_count[category] = 1

        # 确定总体风险级别
        risk_level = "info"
        for level in ["critical", "high", "medium", "low"]:
            if severity_count[level] > 0:
                risk_level = level
                break

        return {
            "total_findings": len(findings),
            "severity_distribution": severity_count,
            "category_distribution": category_count,
            "risk_level": risk_level,
        }

    def _find_executable(self, app_dir: str) -> Optional[str]:
        """
        查找应用的可执行文件

        Args:
            app_dir: 应用目录

        Returns:
            可执行文件路径或None
        """
        # 尝试从Info.plist获取可执行文件名
        info_plist_path = os.path.join(app_dir, "Info.plist")
        if os.path.exists(info_plist_path):
            try:
                import plistlib

                with open(info_plist_path, "rb") as f:
                    plist_data = plistlib.load(f)

                if "CFBundleExecutable" in plist_data:
                    executable_name = plist_data["CFBundleExecutable"]
                    executable_path = os.path.join(app_dir, executable_name)
                    if os.path.exists(executable_path) and os.path.isfile(executable_path):
                        return executable_path
            except Exception:
                pass

        # 如果无法从Info.plist获取，尝试查找所有二进制文件
        for item in os.listdir(app_dir):
            item_path = os.path.join(app_dir, item)
            # 检查文件类型
            if os.path.isfile(item_path) and not item.endswith(
                (".plist", ".storyboard", ".nib", ".png", ".jpg", ".json")
            ):
                try:
                    from src.utils.binary_strings import is_macho_executable

                    if is_macho_executable(item_path):
                        return item_path
                except Exception:
                    pass

        return None

    def _search_in_file(self, file_path: str, patterns: List[str]) -> List[Dict[str, Any]]:
        """
        在文件中搜索模式

        Args:
            file_path: 文件路径
            patterns: 正则表达式模式列表

        Returns:
            匹配结果列表
        """
        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            return []

        matches = []

        try:
            # 对于二进制文件，使用strings命令
            is_binary = False
            with open(file_path, "rb") as f:
                try:
                    content = f.read(1024).decode("utf-8")
                except UnicodeDecodeError:
                    is_binary = True

            if is_binary:
                # 使用binary_strings提取字符串（无subprocess）
                from src.utils.binary_strings import extract_strings_from_file

                lines = extract_strings_from_file(file_path)
                if lines:
                    # 搜索模式
                    for pattern in patterns:
                        pattern_regex = re.compile(pattern)

                        for line_number, line in enumerate(lines, 1):
                            match = pattern_regex.search(line)
                            if match:
                                matches.append(
                                    {
                                        "file": file_path,
                                        "line": line_number,
                                        "text": line,
                                        "pattern": pattern,
                                    }
                                )
            else:
                # 对于文本文件，直接读取内容
                with open(file_path, errors="ignore", encoding="utf-8") as f:
                    lines = f.readlines()

                # 搜索模式
                for pattern in patterns:
                    pattern_regex = re.compile(pattern)

                    for line_number, line in enumerate(lines, 1):
                        match = pattern_regex.search(line)
                        if match:
                            matches.append(
                                {
                                    "file": file_path,
                                    "line": line_number,
                                    "text": line.strip(),
                                    "pattern": pattern,
                                }
                            )
        except Exception as e:
            logger.error(f"搜索文件 {file_path} 时出错: {e}")

        return matches

    def _search_in_directory(
        self, dir_path: str, patterns: List[str], extensions: Optional[List[str]] = None
    ) -> List[Dict[str, Any]]:
        """
        在目录中搜索模式

        Args:
            dir_path: 目录路径
            patterns: 正则表达式模式列表
            extensions: 文件扩展名过滤器

        Returns:
            匹配结果列表
        """
        if not os.path.exists(dir_path) or not os.path.isdir(dir_path):
            return []

        matches = []

        for root, _, files in os.walk(dir_path):
            for file in files:
                # 如果指定了扩展名过滤器，检查文件扩展名
                if extensions and not any(file.endswith(ext) for ext in extensions):
                    continue

                file_path = os.path.join(root, file)
                file_matches = self._search_in_file(file_path, patterns)
                matches.extend(file_matches)

        return matches

    def _check_jailbreak_detection(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查越狱检测实现

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 搜索越狱检测相关代码
        jb_patterns = self.search_patterns.get("jailbreak_detection", [])

        # 在可执行文件中搜索
        if executable_path:
            matches = self._search_in_file(executable_path, jb_patterns)

            # 如果找到越狱检测相关代码，则不报告问题
            if matches:
                return None

        # 在整个应用目录中搜索（主要是Objective-C/Swift源代码）
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches = self._search_in_directory(app_dir, jb_patterns, source_extensions)

        # 如果找到越狱检测相关代码，则不报告问题
        if matches:
            return None

        # 未找到越狱检测相关代码，报告问题
        return {
            "description": "应用未实现越狱检测，在越狱环境可能存在安全风险。未找到与越狱检测相关的代码或字符串。",
            "recommendation": "实现越狱检测机制，防止应用在越狱设备上运行或采取额外安全措施。可检测常见越狱迹象如Cydia、Substrate文件路径，以及使用多种检测方法组合以提高检测可靠性。",
            "locations": [{"file": executable_path or app_dir, "note": "未找到越狱检测实现"}],
        }

    def _check_insecure_data_storage(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查不安全的数据存储

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        storage_patterns = self.search_patterns.get("insecure_storage", [])

        # 在可执行文件中搜索
        matches = []
        if executable_path:
            matches.extend(self._search_in_file(executable_path, storage_patterns))

        # 在整个应用目录中搜索
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches.extend(self._search_in_directory(app_dir, storage_patterns, source_extensions))

        if matches:
            # 发现可能的不安全存储
            return {
                "description": "应用可能使用不安全的方法存储敏感数据，如NSUserDefaults、明文文件或不安全的Keychain访问控制。",
                "recommendation": "对敏感数据使用安全的存储方式，如适当保护级别的Keychain项、经过加密的文件或安全Enclave。避免在NSUserDefaults或明文文件中存储敏感信息。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]  # 限制显示的匹配数量
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_insecure_communication(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查不安全的网络通信

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 检查Info.plist中的ATS设置
        try:
            import plistlib

            with open(info_plist_path, "rb") as f:
                plist_data = plistlib.load(f)

            ats_settings = plist_data.get("NSAppTransportSecurity", {})

            # 检查是否禁用了ATS
            if ats_settings.get("NSAllowsArbitraryLoads", False):
                return {
                    "description": "应用禁用了App Transport Security (ATS)，允许不安全的HTTP连接，可能导致中间人攻击风险。",
                    "recommendation": "启用ATS，确保所有网络通信使用HTTPS。如需HTTP访问特定域名，应使用NSExceptionDomains为每个域名单独配置例外，而不是完全禁用ATS。",
                    "locations": [
                        {
                            "file": info_plist_path,
                            "key": "NSAppTransportSecurity.NSAllowsArbitraryLoads",
                        }
                    ],
                    "evidence": {
                        "ATS_disabled": True,
                        "plist_entry": "NSAllowsArbitraryLoads = true",
                    },
                }

            # 检查不安全的例外域名
            exception_domains = ats_settings.get("NSExceptionDomains", {})
            if exception_domains:
                for domain, settings in exception_domains.items():
                    if settings.get("NSExceptionAllowsInsecureHTTPLoads", False):
                        return {
                            "description": f"应用为域名 '{domain}' 配置了允许不安全HTTP连接的例外，可能导致中间人攻击风险。",
                            "recommendation": "尽可能对所有域名使用HTTPS。如果特定API只支持HTTP，考虑实施额外的安全措施，如不通过HTTP传输敏感数据、实现证书固定或使用客户端加密。",
                            "locations": [
                                {
                                    "file": info_plist_path,
                                    "key": f"NSAppTransportSecurity.NSExceptionDomains.{domain}",
                                }
                            ],
                            "evidence": {"insecure_domain": domain, "allows_http": True},
                        }

        except Exception as e:
            logger.error(f"检查ATS设置时出错: {e}")

        # 检查不安全的SSL实现
        ssl_patterns = self.search_patterns.get("insecure_ssl", [])

        # 在可执行文件和源代码中搜索
        matches = []
        if executable_path:
            matches.extend(self._search_in_file(executable_path, ssl_patterns))

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches.extend(
            self._search_in_directory(
                app_dir, source_patterns=ssl_patterns, extensions=source_extensions
            )
        )

        if matches:
            return {
                "description": "应用可能包含不安全的SSL/TLS实现，如禁用证书验证或接受不可信证书，可能导致中间人攻击风险。",
                "recommendation": "确保正确实现SSL/TLS验证，不要禁用或绕过证书验证。考虑实现证书固定以增强安全性。禁止使用allowsAnyHTTPSCertificate或类似设置。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_weak_crypto(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查弱加密实现

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        crypto_patterns = self.search_patterns.get("weak_crypto", [])

        # 在可执行文件和源代码中搜索
        matches = []
        if executable_path:
            matches.extend(self._search_in_file(executable_path, crypto_patterns))

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches.extend(self._search_in_directory(app_dir, crypto_patterns, source_extensions))

        if matches:
            return {
                "description": "应用可能使用弱加密算法或不安全的加密模式，如DES、3DES、RC4、MD5或SHA1，或者ECB模式，这些都被认为是不安全的。",
                "recommendation": "使用强加密算法和安全模式，如AES-256 GCM模式，并使用安全的哈希函数如SHA-256或更高版本。避免使用已知弱算法如DES、3DES、RC4、MD5和SHA1，以及不安全的ECB模式。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_insecure_auth(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查不安全的认证机制

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 这个检查需要更复杂的静态和动态分析，此处仅为示例
        # 检查是否有硬编码的凭证
        credential_patterns = self.search_patterns.get("hardcoded_credentials", [])

        # 在可执行文件和源代码中搜索
        matches = []
        if executable_path:
            matches.extend(self._search_in_file(executable_path, credential_patterns))

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift", ".plist", ".strings", ".json"]
        matches.extend(self._search_in_directory(app_dir, credential_patterns, source_extensions))

        if matches:
            return {
                "description": "应用可能包含硬编码的凭证或不安全的认证实现，可能导致认证绕过或凭证泄露。",
                "recommendation": "避免在代码或配置文件中硬编码凭证。实现安全的认证机制，如OAuth 2.0 或 OpenID Connect，并确保使用HTTPS保护认证流程。考虑实现生物识别认证作为附加安全层。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_client_side_injection(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查客户端数据注入

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 检查WebView中的JavaScript注入
        injection_patterns = [
            r"(?i)evaluateJavaScript",
            r"(?i)stringByEvaluatingJavaScriptFromString",
            r"(?i)loadHTMLString",
            r"(?i)loadRequest",
            r"(?i)UIWebView",
            r"(?i)WKWebView\s+load",
        ]

        # 在可执行文件和源代码中搜索
        matches = []
        if executable_path:
            matches.extend(self._search_in_file(executable_path, injection_patterns))

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches.extend(self._search_in_directory(app_dir, injection_patterns, source_extensions))

        if matches:
            # 进一步检查是否有用户输入到WebView的情况
            # 这需要更复杂的静态分析，此处仅为简化示例
            return {
                "description": "应用使用WebView加载动态内容或执行JavaScript，可能存在跨站脚本(XSS)或JavaScript注入风险，特别是当处理不可信的用户输入时。",
                "recommendation": "确保WebView中加载的所有内容都经过严格验证和净化。避免将用户输入直接注入到HTML或JavaScript中。考虑使用内容安全策略(CSP)限制WebView中的脚本执行。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_sensitive_info_leakage(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查敏感信息泄露

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 这与硬编码凭证检查重叠
        credential_patterns = self.search_patterns.get("hardcoded_credentials", [])

        # 扩展敏感信息模式
        sensitive_patterns = credential_patterns + [
            r"(?i)private\s*key",
            r"(?i)secret\s*key",
            r"(?i)api\s*key",
            r"(?i)auth\s*token",
            r"(?i)bearer\s*token",
            r"(?i)firebase.*json",
            r"(?i)google.*json",
            r"(?i)aws.*key",
            r"(?i)access\s*key\s*id",
        ]

        # 在整个应用中搜索各种文件类型
        matches = self._search_in_directory(app_dir, sensitive_patterns)

        if matches:
            return {
                "description": "应用可能在代码或配置文件中包含敏感信息，如API密钥、凭证或令牌，这可能导致未授权访问。",
                "recommendation": "避免在代码、配置文件或资源中存储敏感信息。使用安全的存储方式如Keychain，或考虑实现安全的API密钥检索机制。确保敏感信息不会被包含在备份或日志中。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_insecure_webview(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查不安全的WebView配置

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        webview_patterns = self.search_patterns.get("insecure_webview", [])

        # 在可执行文件和源代码中搜索
        matches = []
        if executable_path:
            matches.extend(self._search_in_file(executable_path, webview_patterns))

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches.extend(self._search_in_directory(app_dir, webview_patterns, source_extensions))

        if matches:
            return {
                "description": "应用配置了不安全的WebView设置，如启用JavaScript执行、允许文件访问或跨域访问，可能导致远程代码执行或敏感数据泄露。",
                "recommendation": "限制WebView功能，仅启用必要的特性。禁用JavaScript文件访问，不允许跨域请求。避免加载不可信的内容，并实现内容安全策略(CSP)。考虑使用WKWebView代替废弃的UIWebView。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_log_leakage(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查日志泄露

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        log_patterns = self.search_patterns.get("logging", [])

        # 在可执行文件和源代码中搜索
        matches = []
        if executable_path:
            matches.extend(self._search_in_file(executable_path, log_patterns))

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches.extend(self._search_in_directory(app_dir, log_patterns, source_extensions))

        if matches:
            return {
                "description": "应用广泛使用日志记录功能，可能在日志中泄露敏感信息，包括用户数据、认证凭证或会话标识符。",
                "recommendation": "避免在生产环境中记录敏感信息。实现日志过滤机制，在发布版本中移除或限制日志记录。确保敏感数据如凭证、会话标识符或个人信息在记录前被移除或掩码处理。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_binary_protections(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查二进制保护措施

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        if not executable_path:
            return None

        missing_protections = []

        try:
            # 检查是否启用了PIE（位置无关可执行文件）
            result = subprocess.run(
                ["otool", "-hv", executable_path], capture_output=True, text=True
            )
            if result.returncode == 0:
                if "PIE" not in result.stdout:
                    missing_protections.append("PIE (位置无关可执行文件)")

            # 检查栈保护（Stack Canary）
            result = subprocess.run(
                ["otool", "-I", "-v", executable_path], capture_output=True, text=True
            )
            if result.returncode == 0:
                if (
                    "__stack_chk_guard" not in result.stdout
                    and "__stack_chk_fail" not in result.stdout
                ):
                    missing_protections.append("Stack Canary (栈保护)")

            # 检查ARC（自动引用计数）
            result = subprocess.run(
                ["otool", "-I", "-v", executable_path], capture_output=True, text=True
            )
            if result.returncode == 0:
                if "objc_release" not in result.stdout and "objc_retain" not in result.stdout:
                    missing_protections.append("ARC (自动引用计数)")

            # 检查代码签名
            result = subprocess.run(
                ["codesign", "-d", "-v", executable_path], capture_output=True, text=True
            )
            if result.returncode != 0:
                missing_protections.append("代码签名")

        except Exception as e:
            logger.error(f"检查二进制保护措施时出错: {e}")

        if missing_protections:
            return {
                "description": f"应用二进制文件缺少以下保护措施: {', '.join(missing_protections)}，可能增加应用被攻击的风险。",
                "recommendation": "确保启用所有标准二进制保护措施。使用PIE防止地址空间布局随机化绕过，启用Stack Canary防止栈溢出攻击，使用ARC防止内存管理错误，并确保应用已正确签名。",
                "locations": [
                    {
                        "file": executable_path,
                        "note": f"缺少保护措施: {', '.join(missing_protections)}",
                    }
                ],
                "evidence": {"missing_protections": missing_protections},
            }

        return None

    def _check_keyboard_cache(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查键盘缓存风险

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 搜索关于禁用键盘缓存的代码
        patterns = [
            r"(?i)secureTextEntry\s*=\s*true",
            r"(?i)autocorrectionType\s*=\s*UITextAutocorrectionTypeNo",
            r"(?i)setSecureTextEntry\s*:\s*YES",
            r"(?i)isSecureTextEntry\s*=\s*true",
        ]

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches = self._search_in_directory(app_dir, patterns, source_extensions)

        # 如果找到足够的匹配，假设应用正确处理了键盘缓存
        if len(matches) >= 2:
            return None

        return {
            "description": "应用可能未禁用敏感字段的键盘缓存，这可能导致敏感数据（如密码、信用卡号）被存储在键盘缓存中。",
            "recommendation": "对敏感输入字段使用secureTextEntry属性，禁用自动更正和预测功能。对自定义输入控件确保设置autocorrectionType = .no和secureTextEntry = true来防止键盘缓存敏感数据。",
            "locations": [{"file": app_dir, "note": "应用源代码中很少或没有键盘缓存防护实现"}],
        }

    def _check_clipboard_risks(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查剪贴板风险

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 搜索关于复制到剪贴板的代码
        patterns = [
            r"(?i)UIPasteboard\s+general",
            r"(?i)generalPasteboard",
            r"(?i)setPersistent",
            r"(?i)setString\s*:",
            r"(?i)setData\s*:",
        ]

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches = self._search_in_directory(app_dir, patterns, source_extensions)

        if matches:
            return {
                "description": "应用使用UIPasteboard，可能允许敏感数据复制到系统剪贴板，这些数据可能被其他应用访问。",
                "recommendation": "限制敏感数据复制到剪贴板，或使用自定义剪贴板功能代替系统剪贴板。如需使用系统剪贴板，确保敏感数据如密码或令牌不会被复制，或实现自动清除机制。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_cert_pinning(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查证书固定实现

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 搜索关于证书固定的代码
        pinning_patterns = self.search_patterns.get("cert_pinning", [])

        # 在可执行文件和源代码中搜索
        matches = []
        if executable_path:
            matches.extend(self._search_in_file(executable_path, pinning_patterns))

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches.extend(self._search_in_directory(app_dir, pinning_patterns, source_extensions))

        # 如果找到证书固定的实现，则不报告问题
        if matches:
            return None

        return {
            "description": "应用未实现证书固定(Certificate Pinning)，可能易于中间人攻击，特别是在不可信网络环境中。",
            "recommendation": "实现证书固定以增强TLS连接安全。可固定服务器的公钥、证书或CA证书。使用TrustKit或AFNetworking等库实现证书固定，或使用Apple的证书透明度API。注意设计适当的证书更新策略。",
            "locations": [{"file": app_dir, "note": "未找到证书固定实现"}],
        }

    def _check_sensitive_data_caching(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查敏感数据缓存

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 在源代码中搜索可能的缓存机制
        patterns = [
            r"(?i)NSCache",
            r"(?i)URLCache",
            r"(?i)NSURLCache",
            r"(?i)diskCache",
            r"(?i)memoryCache",
            r"(?i)setExpirationDate",
            r"(?i)cachesDirectory",
        ]

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches = self._search_in_directory(app_dir, patterns, source_extensions)

        if matches:
            return {
                "description": "应用使用缓存机制，但可能未正确处理敏感数据的缓存，可能导致敏感信息被存储在设备缓存中。",
                "recommendation": "避免缓存敏感数据，或确保缓存的敏感数据经过加密。对包含敏感数据的请求使用NSURLRequestReloadIgnoringLocalCacheData选项，避免将敏感响应数据存储在URLCache中。定期清理应用缓存目录中的敏感数据。",
                "locations": [
                    {"file": match["file"], "line": match["line"], "code": match["text"]}
                    for match in matches[:5]
                ],
                "evidence": {
                    "matches_count": len(matches),
                    "sample_matches": [m["text"] for m in matches[:3]],
                },
            }

        return None

    def _check_snapshot_protection(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查屏幕快照保护

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 搜索关于屏幕快照保护的代码
        patterns = [
            r"(?i)applicationDidEnterBackground",
            r"(?i)UIImageView",
            r"(?i)UIVisualEffectView",
            r"(?i)blurEffect",
            r"(?i)hideScreen",
        ]

        # 在整个应用目录中搜索源代码
        source_extensions = [".h", ".m", ".mm", ".swift"]
        matches = self._search_in_directory(app_dir, patterns, source_extensions)

        # 需要进一步分析这些匹配项，确定是否实现了屏幕保护
        # 这需要更复杂的静态分析，此处仅为示例实现
        has_protection = False
        for match in matches:
            # 检查是否有屏幕保护相关代码
            if "applicationDidEnterBackground" in match["text"] and (
                "blur" in match["text"].lower() or "hide" in match["text"].lower()
            ):
                has_protection = True
                break

        if not has_protection:
            return {
                "description": "应用可能未实现屏幕快照保护，当应用切换到后台时，iOS可能会捕获屏幕内容并显示在多任务视图中，可能泄露敏感信息。",
                "recommendation": "在应用进入后台前（applicationDidEnterBackground方法中）保护敏感内容。可使用模糊视图（UIVisualEffectView with blur effect）覆盖敏感内容，或使用纯色视图或占位图像替换敏感内容。",
                "locations": [{"file": app_dir, "note": "未找到足够的屏幕快照保护实现"}],
            }

        return None

    def _check_dynamic_jailbreak_bypass(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查动态越狱检测绕过

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 这需要动态分析，此处仅为示例实现
        if not self.dynamic_analysis:
            return None

        # 在实际实现中，这需要在越狱设备或模拟器上运行应用，并尝试绕过越狱检测
        return None

    def _check_dynamic_sensitive_data(
        self, app_dir: str, executable_path: str, info_plist_path: str
    ) -> Optional[Dict[str, Any]]:
        """
        检查动态敏感数据暴露

        Args:
            app_dir: 应用目录
            executable_path: 可执行文件路径
            info_plist_path: Info.plist文件路径

        Returns:
            发现的问题或None
        """
        # 这需要动态分析，此处仅为示例实现
        if not self.dynamic_analysis:
            return None

        # 在实际实现中，这需要在设备或模拟器上运行应用，并监控内存中的敏感数据
        return None


if __name__ == "__main__":
    # 简单命令行接口
    import argparse

    parser = argparse.ArgumentParser(description="iOS应用安全检查引擎")
    parser.add_argument("app_dir", help="解压的应用目录")
    parser.add_argument("--plist", help="Info.plist文件路径 (默认为<app_dir>/Info.plist)")
    parser.add_argument("--output", help="输出文件路径")
    parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="low",
        help="最低严重性阈值",
    )
    parser.add_argument(
        "--depth", choices=["basic", "standard", "deep"], default="standard", help="分析深度"
    )
    parser.add_argument("--dynamic", action="store_true", help="启用动态分析")
    parser.add_argument("--patterns", help="自定义搜索模式文件路径")
    parser.add_argument("--format", choices=["json", "text"], default="text", help="输出格式")

    args = parser.parse_args()

    # 设置Info.plist路径
    info_plist_path = args.plist if args.plist else os.path.join(args.app_dir, "Info.plist")

    # 创建安全检查引擎
    engine = SecurityCheckEngine(
        {
            "rule_severity_threshold": args.severity,
            "dynamic_analysis": args.dynamic,
            "search_patterns_path": args.patterns,
            "report_format": args.format,
        }
    )

    try:
        # 初始化安全检查引擎
        if not engine.initialize():
            print("初始化安全检查引擎失败")
            sys.exit(1)

        # 检查应用安全问题
        options = {"depth": args.depth}

        results = engine.check_app(args.app_dir, info_plist_path, options)

        # 输出结果
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                if args.format == "json":
                    json.dump(results, f, indent=2)
                else:
                    f.write("iOS应用安全检查报告\n")
                    f.write("======================\n\n")
                    f.write(f"应用: {results['metadata']['analysis_info']['app_name']}\n")
                    f.write(f"分析深度: {args.depth}\n")
                    f.write(
                        f"总体风险级别: {results['metadata']['summary']['risk_level'].upper()}\n"
                    )
                    f.write(f"发现问题: {len(results['findings'])}\n\n")

                    # 输出问题摘要
                    if results["findings"]:
                        f.write("发现的问题:\n")
                        for i, finding in enumerate(results["findings"], 1):
                            f.write(
                                f"{i}. [{finding.get('severity', '').upper()}] {finding.get('title', '未知问题')}\n"
                            )
                            f.write(f"   描述: {finding.get('description', '无描述')}\n")
                            if "recommendation" in finding:
                                f.write(f"   建议: {finding['recommendation']}\n")
                            f.write("\n")

            print(f"安全检查报告已保存到: {args.output}")
        else:
            # 打印简单摘要
            print("iOS应用安全检查完成")
            print(f"总体风险级别: {results['metadata']['summary']['risk_level'].upper()}")
            print(f"发现问题: {len(results['findings'])}")

            # 按严重性统计
            severity_counts = results["metadata"]["summary"]["severity_distribution"]
            for severity, count in severity_counts.items():
                if count > 0:
                    print(f"- {severity.upper()}: {count}")

    except Exception as e:
        print(f"安全检查失败: {e!s}")
        sys.exit(1)
