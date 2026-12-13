#!/usr/bin/env python3
"""
iOS沙盒隔离绕过检测器

检测iOS应用中可能绕过沙盒限制的技术和代码模式。
支持静态分析、代码模式匹配和URL方案绕过检测。

作者: Claude
日期: 2025-05-28
版本: 0.1.0
"""

import json
import logging
import os
import re
import subprocess
import tempfile
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from src.domain.types import Severity as SeverityLevel


# 配置日志
logger = logging.getLogger(__name__)


class BypassTechnique(Enum):
    """沙盒绕过技术枚举"""

    SYMLINK_ATTACK = "symlink_attack"  # 符号链接攻击
    URL_SCHEME_BYPASS = "url_scheme_bypass"  # URL方案绕过
    WEBVIEW_FILE_ACCESS = "webview_file_access"  # WebView文件访问
    PASTEBOARD_DATA_LEAKAGE = "pasteboard_data_leakage"  # 剪贴板数据泄漏
    KEYCHAIN_SHARING_ABUSE = "keychain_sharing_abuse"  # 钥匙串共享滥用
    FILE_SHARING_BYPASS = "file_sharing_bypass"  # 文件共享绕过
    APPGROUP_PERMISSIONS = "appgroup_permissions"  # 应用组权限扩展
    UNIVERSAL_LINK_HIJACKING = "universal_link_hijacking"  # 通用链接劫持
    CUSTOM_URL_HANDLING = "custom_url_handling"  # 自定义URL处理
    WEBVIEW_JAVASCRIPT_BRIDGE = "webview_javascript_bridge"  # WebView JavaScript桥
    UNVALIDATED_DEEPLINKS = "unvalidated_deeplinks"  # 未验证的深链接
    LOCAL_NETWORK_ACCESS = "local_network_access"  # 本地网络访问
    USER_DEFAULTS_MISUSE = "user_defaults_misuse"  # NSUserDefaults滥用


class SandboxBypassDetector:
    """iOS沙盒隔离绕过检测器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化沙盒绕过检测器

        参数:
            config: 配置字典
        """
        self.config = config or {}

        # 初始化临时目录
        self.temp_dir = tempfile.mkdtemp(prefix="sandbox_bypass_detector_")

        # 初始化代码模式
        self._init_code_patterns()

    def _init_code_patterns(self) -> None:
        """初始化代码模式匹配规则"""
        self.code_patterns = {
            # 符号链接攻击相关模式
            BypassTechnique.SYMLINK_ATTACK: [
                r"(?i)symlink\s*\(",
                r"(?i)NSFileManager.*\bcreateSymbolicLink",
                r"(?i)link\s*\(",
                r"\[\s*NSFileManager\s+defaultManager\s*\]\s*createSymbolicLinkAtPath\s*:",
            ],
            # URL方案绕过相关模式
            BypassTechnique.URL_SCHEME_BYPASS: [
                r"(?i)UIApplication\s*\.shared\.open\s*\(",
                r"(?i)\[\s*UIApplication\s+sharedApplication\s*\]\s*openURL\s*:",
                r"(?i)canOpenURL\s*:",
                r"(?i)application\s*:\s*open\s*URL\s*:",
                r"(?i)application\s*:\s*handleOpen\s*URL\s*:",
            ],
            # WebView文件访问相关模式
            BypassTechnique.WEBVIEW_FILE_ACCESS: [
                r"(?i)WKWebView\s*\.\s*load\s*\(.*?file:\/\/",
                r"(?i)WKWebView\s*\.\s*loadFileURL\s*\(",
                r"(?i)UIWebView\s*\.\s*loadRequest\s*\(.*?file:\/\/",
                r"(?i)javaScriptEnabled\s*=\s*true",
                r"(?i)allowFileAccessFromFileURLs\s*=\s*true",
                r"(?i)allowUniversalAccessFromFileURLs\s*=\s*true",
            ],
            # 剪贴板数据泄漏相关模式
            BypassTechnique.PASTEBOARD_DATA_LEAKAGE: [
                r"(?i)UIPasteboard\s*\.\s*general\s*\.?",
                r"(?i)UIPasteboard\s*\.\s*general\s*\.string",
                r"(?i)UIPasteboard\s*\.\s*general\s*\.URL",
                r"(?i)UIPasteboard\s*\.\s*general\s*\.image",
                r"(?i)UIPasteboard\s*\.\s*general\s*\.setItems\s*\(",
            ],
            # 钥匙串共享滥用相关模式
            BypassTechnique.KEYCHAIN_SHARING_ABUSE: [
                r"(?i)kSecAttrAccessibleAlways",
                r"(?i)kSecAttrAccessible\s*:\s*kSecAttrAccessibleAlways",
                r"(?i)kSecAttrAccessGroup",
                r"(?i)kSecAttrAccessible\s*:\s*kSecAttrAccessibleAfterFirstUnlock",
                r"(?i)kSecAttrSynchronizable\s*:\s*kCFBooleanTrue",
            ],
            # 文件共享绕过相关模式
            BypassTechnique.FILE_SHARING_BYPASS: [
                r"(?i)UIFileSharingEnabled\s*",
                r"(?i)LSSupportsOpeningDocumentsInPlace\s*",
                r"(?i)UISupportsDocumentBrowser\s*",
                r"(?i)NSFileManager\s*\.\s*default.*\s*\.url\s*\(.*\.documentDirectory",
            ],
            # 应用组权限扩展相关模式
            BypassTechnique.APPGROUP_PERMISSIONS: [
                r"(?i)NSFileManager\s*\.\s*default.*\s*\.containerURL\s*\(forSecurityApplicationGroupIdentifier:",
                r"(?i)initWithSuiteName\s*:",
                r"(?i)sharedApplication\s*\.\s*delegate\s*\.\s*application\s*Cache",
                r"(?i)NSUserDefaults\s*\(suiteName:",
            ],
            # 通用链接劫持相关模式
            BypassTechnique.UNIVERSAL_LINK_HIJACKING: [
                r"(?i)application\s*\(\s*.*\s*,\s*continue\s*userActivity\s*:",
                r"(?i)application\s*\(\s*.*\s*,\s*open\s*\s*universalLinksOnly\s*:",
                r"(?i)NSUserActivity\s*\.\s*activityType\s*=",
                r"(?i)universalLinksOnly\s*:\s*true",
            ],
            # 自定义URL处理相关模式
            BypassTechnique.CUSTOM_URL_HANDLING: [
                r"(?i)application\s*\(\s*.*\s*,\s*open\s*URL\s*:.*\s*options\s*:",
                r"(?i)url\s*\.\s*scheme\s*==",
                r"(?i)url\s*\.\s*host\s*==",
                r"(?i)url\s*\.\s*path\s*==",
                r"(?i)url\s*\.\s*query",
            ],
            # WebView JavaScript桥相关模式
            BypassTechnique.WEBVIEW_JAVASCRIPT_BRIDGE: [
                r"(?i)WKUserContentController\s*\.\s*add\s*\(",
                r"(?i)WKScriptMessageHandler",
                r"(?i)userContentController\s*\(\s*.*\s*,\s*didReceive\s*:",
                r"(?i)addScriptMessageHandler\s*:",
                r"(?i)evaluateJavaScript\s*:",
            ],
            # 未验证的深链接相关模式
            BypassTechnique.UNVALIDATED_DEEPLINKS: [
                r"(?i)application\s*\(\s*.*\s*,\s*open\s*URL\s*:.*\s*options\s*:.*\s*\).*\s*return\s*true",
                r"(?i)application\s*\(\s*.*\s*,\s*continue\s*userActivity\s*:.*\s*\).*\s*return\s*true",
                r"(?i)url\s*\.\s*absoluteString",
                r"(?i)handleURL\s*:",
            ],
            # 本地网络访问相关模式
            BypassTechnique.LOCAL_NETWORK_ACCESS: [
                r"(?i)NSLocalNetworkUsageDescription",
                r"(?i)MCNearbyServiceBrowser",
                r"(?i)\.local\s*\/",
                r"(?i)192\.168\.",
                r"(?i)10\.[0-9]+\.",
                r"(?i)172\.(1[6-9]|2[0-9]|3[0-1])\.",
            ],
            # NSUserDefaults滥用相关模式
            BypassTechnique.USER_DEFAULTS_MISUSE: [
                r"(?i)UserDefaults\s*\.\s*standard\s*\.\s*set\s*\(",
                r"(?i)NSUserDefaults\s*\.\s*standardUserDefaults\s*\.\s*set.*forKey\s*:",
                r"(?i)NSUserDefaults\s*\.\s*standardUserDefaults\s*\.\s*object\s*ForKey\s*:",
                r"(?i)UserDefaults\s*\.\s*standard\s*\.\s*[a-zA-Z]+\s*\(\s*forKey\s*:",
            ],
        }

        # 初始化技术说明和严重性级别
        self.technique_descriptions = {
            BypassTechnique.SYMLINK_ATTACK: {
                "name": "符号链接攻击",
                "description": "使用符号链接尝试访问沙盒外的文件或目录",
                "severity": SeverityLevel.HIGH,
                "impact": "可能访问到沙盒外的敏感文件或系统文件",
                "recommendation": "避免使用符号链接，并在文件操作前验证路径",
            },
            BypassTechnique.URL_SCHEME_BYPASS: {
                "name": "URL方案绕过",
                "description": "使用URL方案与其他应用交互，可能导致数据泄露或越权访问",
                "severity": SeverityLevel.MEDIUM,
                "impact": "可能通过URL方案向其他应用泄露敏感数据",
                "recommendation": "使用安全且验证的URL方案处理，避免在URL中传递敏感数据",
            },
            BypassTechnique.WEBVIEW_FILE_ACCESS: {
                "name": "WebView文件访问",
                "description": "WebView配置允许访问本地文件系统，可能导致敏感数据泄露",
                "severity": SeverityLevel.HIGH,
                "impact": "JavaScript可能访问应用本地文件，导致数据泄露",
                "recommendation": "禁用WebView的本地文件访问，或限制对特定安全文件的访问",
            },
            BypassTechnique.PASTEBOARD_DATA_LEAKAGE: {
                "name": "剪贴板数据泄漏",
                "description": "应用读取或写入系统剪贴板，可能导致敏感数据泄露",
                "severity": SeverityLevel.MEDIUM,
                "impact": "敏感数据可能通过系统剪贴板被其他应用访问",
                "recommendation": "避免将敏感数据写入系统剪贴板，或使用应用内私有剪贴板",
            },
            BypassTechnique.KEYCHAIN_SHARING_ABUSE: {
                "name": "钥匙串共享滥用",
                "description": "配置过于宽松的钥匙串访问控制，可能导致凭证泄露",
                "severity": SeverityLevel.HIGH,
                "impact": "敏感凭证可能被未授权的应用或攻击者访问",
                "recommendation": "使用严格的钥匙串访问控制，避免使用kSecAttrAccessibleAlways",
            },
            BypassTechnique.FILE_SHARING_BYPASS: {
                "name": "文件共享绕过",
                "description": "启用文件共享功能，可能导致敏感文件通过iTunes/Finder暴露",
                "severity": SeverityLevel.MEDIUM,
                "impact": "敏感文件可能通过iTunes/Finder被访问和提取",
                "recommendation": "禁用文件共享功能，或确保共享目录不包含敏感数据",
            },
            BypassTechnique.APPGROUP_PERMISSIONS: {
                "name": "应用组权限扩展",
                "description": "使用应用组共享数据，可能扩大数据访问范围",
                "severity": SeverityLevel.MEDIUM,
                "impact": "敏感数据可能被同一应用组的其他应用访问",
                "recommendation": "谨慎使用应用组共享，确保只共享非敏感数据",
            },
            BypassTechnique.UNIVERSAL_LINK_HIJACKING: {
                "name": "通用链接劫持",
                "description": "处理通用链接（Universal Links）的方式不安全，可能导致链接劫持",
                "severity": SeverityLevel.MEDIUM,
                "impact": "用户可能被重定向到恶意网站，或敏感数据通过链接泄露",
                "recommendation": "验证通用链接的来源和内容，实施额外的安全检查",
            },
            BypassTechnique.CUSTOM_URL_HANDLING: {
                "name": "自定义URL处理",
                "description": "不安全处理自定义URL方案，可能导致注入攻击",
                "severity": SeverityLevel.MEDIUM,
                "impact": "攻击者可能通过精心构造的URL执行恶意操作",
                "recommendation": "在处理自定义URL时严格验证参数，避免直接执行URL中的命令",
            },
            BypassTechnique.WEBVIEW_JAVASCRIPT_BRIDGE: {
                "name": "WebView JavaScript桥",
                "description": "在WebView中使用JavaScript桥接原生功能，可能被滥用",
                "severity": SeverityLevel.HIGH,
                "impact": "攻击者可能通过JavaScript桥接访问应用敏感功能",
                "recommendation": "限制JavaScript桥接的功能范围，实施严格的输入验证",
            },
            BypassTechnique.UNVALIDATED_DEEPLINKS: {
                "name": "未验证的深链接",
                "description": "深链接处理缺乏验证，可能被用于恶意目的",
                "severity": SeverityLevel.MEDIUM,
                "impact": "攻击者可能通过深链接执行未授权操作或获取敏感数据",
                "recommendation": "验证深链接的来源和内容，实施适当的权限检查",
            },
            BypassTechnique.LOCAL_NETWORK_ACCESS: {
                "name": "本地网络访问",
                "description": "应用访问本地网络资源，可能导致敏感数据泄露或越权访问",
                "severity": SeverityLevel.MEDIUM,
                "impact": "应用可能访问本地网络中的未授权资源",
                "recommendation": "限制本地网络访问，实施严格的访问控制和加密通信",
            },
            BypassTechnique.USER_DEFAULTS_MISUSE: {
                "name": "NSUserDefaults滥用",
                "description": "在NSUserDefaults中存储敏感数据，缺乏适当保护",
                "severity": SeverityLevel.MEDIUM,
                "impact": "敏感数据可能被未授权的应用或攻击者访问",
                "recommendation": "避免在NSUserDefaults中存储敏感数据，使用Keychain等安全存储方式",
            },
        }

    def detect_bypass_techniques(
        self, app_bundle_path: str, source_code_paths: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        检测应用中的沙盒绕过技术

        参数:
            app_bundle_path: 应用包路径
            source_code_paths: 源代码路径列表（如果有）

        返回:
            检测结果字典
        """
        logger.info(f"开始检测沙盒绕过技术: {app_bundle_path}")

        result = {
            "success": True,
            "app_bundle_path": app_bundle_path,
            "detected_techniques": [],
            "findings_count": 0,
            "risk_level": "low",
            "binary_analysis_results": {},
            "source_code_analysis_results": {},
            "config_analysis_results": {},
            "recommendations": [],
        }

        try:
            # 检查应用包路径是否存在
            if not os.path.exists(app_bundle_path):
                logger.error(f"应用包路径不存在: {app_bundle_path}")
                return {"success": False, "error": "应用包路径不存在"}

            # 分析应用二进制文件
            result["binary_analysis_results"] = self._analyze_binary(app_bundle_path)

            # 分析应用配置文件
            result["config_analysis_results"] = self._analyze_config(app_bundle_path)

            # 如果提供了源代码路径，分析源代码
            if source_code_paths:
                result["source_code_analysis_results"] = self._analyze_source_code(
                    source_code_paths
                )

            # 整合检测结果
            all_findings = []
            all_findings.extend(result["binary_analysis_results"].get("findings", []))
            all_findings.extend(result["config_analysis_results"].get("findings", []))
            all_findings.extend(result["source_code_analysis_results"].get("findings", []))

            # 去重检测到的技术
            detected_techniques = set()
            for finding in all_findings:
                if "technique" in finding:
                    detected_techniques.add(finding["technique"])

            result["detected_techniques"] = list(detected_techniques)
            result["findings_count"] = len(all_findings)

            # 评估风险级别
            result["risk_level"] = self._assess_risk_level(all_findings)

            # 生成建议
            result["recommendations"] = self._generate_recommendations(detected_techniques)

            return result

        except Exception as e:
            logger.error(f"检测沙盒绕过技术时出错: {e}")
            import traceback

            logger.error(traceback.format_exc())
            return {"success": False, "error": str(e)}

    def _analyze_binary(self, app_bundle_path: str) -> Dict[str, Any]:
        """
        分析应用二进制文件

        参数:
            app_bundle_path: 应用包路径

        返回:
            二进制分析结果字典
        """
        binary_results = {"findings": []}

        try:
            # 找到主二进制文件
            binary_path = None
            app_name = os.path.basename(app_bundle_path).replace(".app", "")
            potential_binary_path = os.path.join(app_bundle_path, app_name)

            if os.path.exists(potential_binary_path) and os.path.isfile(potential_binary_path):
                binary_path = potential_binary_path
            else:
                # 尝试在app_bundle_path中查找可执行文件
                for item in os.listdir(app_bundle_path):
                    item_path = os.path.join(app_bundle_path, item)
                    if os.path.isfile(item_path) and os.access(item_path, os.X_OK):
                        binary_path = item_path
                        break

            if not binary_path:
                logger.warning(f"未找到应用二进制文件: {app_bundle_path}")
                return binary_results

            # 提取字符串
            strings_output = self._extract_strings(binary_path)

            # 在字符串中搜索代码模式
            for technique, patterns in self.code_patterns.items():
                technique_value = technique.value
                technique_info = self.technique_descriptions[technique]

                for pattern in patterns:
                    matches = re.findall(pattern, strings_output)

                    if matches:
                        binary_results["findings"].append(
                            {
                                "technique": technique_value,
                                "name": technique_info["name"],
                                "description": technique_info["description"],
                                "severity": technique_info["severity"].value,
                                "impact": technique_info["impact"],
                                "recommendation": technique_info["recommendation"],
                                "evidence": {
                                    "pattern": pattern,
                                    "matches": matches[:5],  # 最多显示5个匹配
                                },
                                "source": "binary_analysis",
                            }
                        )

            return binary_results

        except Exception as e:
            logger.error(f"分析二进制文件时出错: {e}")
            return binary_results

    def _extract_strings(self, binary_path: str) -> str:
        """
        提取二进制文件中的字符串

        参数:
            binary_path: 二进制文件路径

        返回:
            字符串内容
        """
        try:
            from src.utils.binary_strings import extract_strings_from_file

            return "\n".join(extract_strings_from_file(binary_path))
        except Exception:
            logger.warning(f"提取字符串时出错: {binary_path}")
            return ""

    def _analyze_config(self, app_bundle_path: str) -> Dict[str, Any]:
        """
        分析应用配置文件

        参数:
            app_bundle_path: 应用包路径

        返回:
            配置分析结果字典
        """
        config_results = {"findings": []}

        try:
            # 分析Info.plist
            info_plist_path = os.path.join(app_bundle_path, "Info.plist")
            if os.path.exists(info_plist_path):
                with open(info_plist_path, "rb") as f:
                    info_plist = plistlib.load(f)

                    # 检查文件共享配置
                    if "UIFileSharingEnabled" in info_plist and info_plist["UIFileSharingEnabled"]:
                        technique = BypassTechnique.FILE_SHARING_BYPASS
                        technique_info = self.technique_descriptions[technique]

                        config_results["findings"].append(
                            {
                                "technique": technique.value,
                                "name": technique_info["name"],
                                "description": technique_info["description"],
                                "severity": technique_info["severity"].value,
                                "impact": technique_info["impact"],
                                "recommendation": technique_info["recommendation"],
                                "evidence": {
                                    "key": "UIFileSharingEnabled",
                                    "value": "true",
                                    "file": "Info.plist",
                                },
                                "source": "config_analysis",
                            }
                        )

                    # 检查LSSupportsOpeningDocumentsInPlace
                    if (
                        "LSSupportsOpeningDocumentsInPlace" in info_plist
                        and info_plist["LSSupportsOpeningDocumentsInPlace"]
                    ):
                        if (
                            "UIFileSharingEnabled" in info_plist
                            and info_plist["UIFileSharingEnabled"]
                        ):
                            technique = BypassTechnique.FILE_SHARING_BYPASS
                            technique_info = self.technique_descriptions[technique]

                            config_results["findings"].append(
                                {
                                    "technique": technique.value,
                                    "name": technique_info["name"],
                                    "description": "应用同时启用了UIFileSharingEnabled和LSSupportsOpeningDocumentsInPlace，增加了敏感数据泄露风险",
                                    "severity": SeverityLevel.HIGH.value,
                                    "impact": "其他应用和用户可以直接访问和修改应用文档目录中的文件",
                                    "recommendation": "禁用LSSupportsOpeningDocumentsInPlace或确保文档目录中不包含敏感数据",
                                    "evidence": {
                                        "key": "LSSupportsOpeningDocumentsInPlace",
                                        "value": "true",
                                        "file": "Info.plist",
                                    },
                                    "source": "config_analysis",
                                }
                            )

                    # 检查URL方案配置
                    if "CFBundleURLTypes" in info_plist:
                        url_types = info_plist["CFBundleURLTypes"]
                        for url_type in url_types:
                            if "CFBundleURLSchemes" in url_type:
                                schemes = url_type["CFBundleURLSchemes"]

                                generic_schemes = [
                                    "app",
                                    "login",
                                    "auth",
                                    "token",
                                    "oauth",
                                    "payment",
                                    "pay",
                                ]
                                for scheme in schemes:
                                    if scheme.lower() in generic_schemes:
                                        technique = BypassTechnique.URL_SCHEME_BYPASS
                                        technique_info = self.technique_descriptions[technique]

                                        config_results["findings"].append(
                                            {
                                                "technique": technique.value,
                                                "name": technique_info["name"],
                                                "description": f"应用使用通用URL方案'{scheme}'，可能被其他应用劫持",
                                                "severity": technique_info["severity"].value,
                                                "impact": technique_info["impact"],
                                                "recommendation": "使用较为独特的URL方案名称，避免使用通用名称",
                                                "evidence": {
                                                    "key": "CFBundleURLSchemes",
                                                    "value": scheme,
                                                    "file": "Info.plist",
                                                },
                                                "source": "config_analysis",
                                            }
                                        )

                    # 检查本地网络访问配置
                    if "NSLocalNetworkUsageDescription" in info_plist:
                        technique = BypassTechnique.LOCAL_NETWORK_ACCESS
                        technique_info = self.technique_descriptions[technique]

                        config_results["findings"].append(
                            {
                                "technique": technique.value,
                                "name": technique_info["name"],
                                "description": "应用请求本地网络访问权限",
                                "severity": technique_info["severity"].value,
                                "impact": technique_info["impact"],
                                "recommendation": technique_info["recommendation"],
                                "evidence": {
                                    "key": "NSLocalNetworkUsageDescription",
                                    "value": info_plist["NSLocalNetworkUsageDescription"],
                                    "file": "Info.plist",
                                },
                                "source": "config_analysis",
                            }
                        )

            # 分析entitlements文件
            entitlements_path = os.path.join(self.temp_dir, "entitlements.plist")
            try:
                # 尝试使用codesign提取entitlements
                subprocess.check_call(
                    ["codesign", "-d", "--entitlements", entitlements_path, app_bundle_path]
                )

                if os.path.exists(entitlements_path):
                    with open(entitlements_path, "rb") as f:
                        entitlements = plistlib.load(f)

                        # 检查应用组配置
                        if "com.apple.security.application-groups" in entitlements:
                            technique = BypassTechnique.APPGROUP_PERMISSIONS
                            technique_info = self.technique_descriptions[technique]

                            config_results["findings"].append(
                                {
                                    "technique": technique.value,
                                    "name": technique_info["name"],
                                    "description": "应用配置了应用组共享",
                                    "severity": technique_info["severity"].value,
                                    "impact": technique_info["impact"],
                                    "recommendation": technique_info["recommendation"],
                                    "evidence": {
                                        "key": "com.apple.security.application-groups",
                                        "value": entitlements[
                                            "com.apple.security.application-groups"
                                        ],
                                        "file": "entitlements.plist",
                                    },
                                    "source": "config_analysis",
                                }
                            )

                        # 检查Keychain共享配置
                        if "keychain-access-groups" in entitlements:
                            technique = BypassTechnique.KEYCHAIN_SHARING_ABUSE
                            technique_info = self.technique_descriptions[technique]

                            config_results["findings"].append(
                                {
                                    "technique": technique.value,
                                    "name": technique_info["name"],
                                    "description": "应用配置了Keychain共享",
                                    "severity": technique_info["severity"].value,
                                    "impact": technique_info["impact"],
                                    "recommendation": technique_info["recommendation"],
                                    "evidence": {
                                        "key": "keychain-access-groups",
                                        "value": entitlements["keychain-access-groups"],
                                        "file": "entitlements.plist",
                                    },
                                    "source": "config_analysis",
                                }
                            )

                        # 检查通用链接配置
                        if "com.apple.developer.associated-domains" in entitlements:
                            domains = entitlements["com.apple.developer.associated-domains"]
                            applinks_domains = [
                                domain for domain in domains if domain.startswith("applinks:")
                            ]

                            if applinks_domains:
                                technique = BypassTechnique.UNIVERSAL_LINK_HIJACKING
                                technique_info = self.technique_descriptions[technique]

                                config_results["findings"].append(
                                    {
                                        "technique": technique.value,
                                        "name": technique_info["name"],
                                        "description": "应用配置了通用链接（Universal Links）",
                                        "severity": technique_info["severity"].value,
                                        "impact": technique_info["impact"],
                                        "recommendation": technique_info["recommendation"],
                                        "evidence": {
                                            "key": "com.apple.developer.associated-domains",
                                            "value": applinks_domains,
                                            "file": "entitlements.plist",
                                        },
                                        "source": "config_analysis",
                                    }
                                )
            except Exception:
                logger.warning("提取entitlements时出错")

            return config_results

        except Exception as e:
            logger.error(f"分析配置文件时出错: {e}")
            return config_results

    def _analyze_source_code(self, source_code_paths: List[str]) -> Dict[str, Any]:
        """
        分析源代码

        参数:
            source_code_paths: 源代码路径列表

        返回:
            源代码分析结果字典
        """
        source_results = {"findings": []}

        if not source_code_paths:
            return source_results

        try:
            # 遍历源代码文件
            for source_path in source_code_paths:
                if os.path.isdir(source_path):
                    # 查找所有ObjC和Swift文件
                    for root, dirs, files in os.walk(source_path):
                        for file in files:
                            if file.endswith((".m", ".h", ".swift")):
                                file_path = os.path.join(root, file)
                                self._analyze_source_file(file_path, source_results)
                elif os.path.isfile(source_path) and source_path.endswith((".m", ".h", ".swift")):
                    self._analyze_source_file(source_path, source_results)

            return source_results

        except Exception as e:
            logger.error(f"分析源代码时出错: {e}")
            return source_results

    def _analyze_source_file(self, file_path: str, results: Dict[str, Any]) -> None:
        """
        分析单个源代码文件

        参数:
            file_path: 文件路径
            results: 结果字典，将被修改
        """
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as f:
                content = f.read()

                # 检查所有代码模式
                for technique, patterns in self.code_patterns.items():
                    technique_value = technique.value
                    technique_info = self.technique_descriptions[technique]

                    for pattern in patterns:
                        matches = re.findall(pattern, content)

                        if matches:
                            # 查找匹配的行号
                            line_numbers = []
                            for line_num, line in enumerate(content.splitlines(), 1):
                                if re.search(pattern, line):
                                    line_numbers.append(line_num)

                            results["findings"].append(
                                {
                                    "technique": technique_value,
                                    "name": technique_info["name"],
                                    "description": technique_info["description"],
                                    "severity": technique_info["severity"].value,
                                    "impact": technique_info["impact"],
                                    "recommendation": technique_info["recommendation"],
                                    "evidence": {
                                        "file": os.path.basename(file_path),
                                        "pattern": pattern,
                                        "matches": matches[:5],  # 最多显示5个匹配
                                        "lines": line_numbers[:5],  # 最多显示5个行号
                                    },
                                    "source": "source_code_analysis",
                                }
                            )
        except Exception as e:
            logger.warning(f"分析源代码文件时出错: {file_path} - {e}")

    def _assess_risk_level(self, findings: List[Dict[str, Any]]) -> str:
        """
        评估总体风险级别

        参数:
            findings: 发现列表

        返回:
            风险级别字符串
        """
        if not findings:
            return "low"

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for finding in findings:
            severity = finding.get("severity", "info")
            if severity in severity_counts:
                severity_counts[severity] += 1

        # 计算风险级别
        if severity_counts["critical"] > 0:
            return "critical"
        if severity_counts["high"] > 2 or (
            severity_counts["high"] > 0 and severity_counts["medium"] > 2
        ):
            return "high"
        if severity_counts["high"] > 0 or severity_counts["medium"] > 2:
            return "medium"
        if severity_counts["medium"] > 0 or severity_counts["low"] > 3:
            return "low"
        return "info"

    def _generate_recommendations(self, detected_techniques: Set[str]) -> List[str]:
        """
        根据检测到的技术生成建议

        参数:
            detected_techniques: 检测到的技术集合

        返回:
            建议列表
        """
        recommendations = []

        for technique_str in detected_techniques:
            try:
                technique = BypassTechnique(technique_str)
                technique_info = self.technique_descriptions[technique]
                recommendations.append(technique_info["recommendation"])
            except Exception:
                continue

        # 通用建议
        if detected_techniques:
            recommendations.append("进行全面的安全代码审查，特别关注沙盒访问和数据共享")
            recommendations.append("实施最小权限原则，只请求和使用应用功能所必需的权限和访问")
            recommendations.append("设置适当的文件保护级别，保护敏感数据文件")

        return list(set(recommendations))  # 去重

    def cleanup(self) -> None:
        """清理临时资源"""
        import shutil

        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)


# 使用示例
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="iOS沙盒隔离绕过检测器")
    parser.add_argument("app_bundle_path", help="应用包路径")
    parser.add_argument("--source", nargs="*", help="源代码路径列表")
    parser.add_argument("--output", help="输出文件路径")

    args = parser.parse_args()

    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    detector = SandboxBypassDetector()

    try:
        result = detector.detect_bypass_techniques(args.app_bundle_path, args.source)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
            print(f"检测结果已保存到: {args.output}")
        else:
            print(json.dumps(result, indent=2))
    finally:
        detector.cleanup()
