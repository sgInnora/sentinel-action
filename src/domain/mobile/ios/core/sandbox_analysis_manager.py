#!/usr/bin/env python3

"""
iOS沙盒分析管理器

分析iOS应用的沙盒配置、权限和数据共享机制，评估数据泄露风险，
实现沙盒安全检查规则。

作者: Claude
日期: 2025-04-30
"""

import json
import logging
import os
import plistlib
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ios_sandbox_analyzer")


class SandboxAnalysisManager:
    """
    iOS沙盒分析管理器

    分析iOS应用的沙盒配置和权限，评估潜在的数据泄漏风险。
    提供沙盒安全规则检查和配置分析功能。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化沙盒分析管理器

        Args:
            config: 配置字典，支持以下选项:
                - rule_severity_threshold: 规则严重性阈值
                - custom_rules_path: 自定义规则路径
                - enable_advanced_checks: 启用高级检查
        """
        self.config = config or {}
        self.initialized = False
        self.rules = []

        # 规则严重性阈值
        self.severity_threshold = self.config.get("rule_severity_threshold", "low")

        # 高级检查标志
        self.enable_advanced_checks = self.config.get("enable_advanced_checks", True)

        # 自定义规则路径
        self.custom_rules_path = self.config.get("custom_rules_path")

    def initialize(self) -> bool:
        """
        初始化沙盒分析管理器

        Returns:
            初始化是否成功
        """
        # 加载沙盒检查规则
        self._load_rules()

        # 加载自定义规则
        if self.custom_rules_path and os.path.exists(self.custom_rules_path):
            self._load_custom_rules(self.custom_rules_path)

        self.initialized = True
        logger.info("沙盒分析管理器初始化完成")
        return True

    def _load_rules(self) -> None:
        """加载沙盒分析规则"""
        # 沙盒风险规则
        self.rules = [
            {
                "id": "SANDBOX-001",
                "name": "App Transport Security配置风险",
                "description": "ATS配置存在安全风险，应用可能允许不安全的HTTP连接",
                "check": self._check_ats_configuration,
                "severity": "high",
                "category": "NETWORK_SECURITY",
            },
            {
                "id": "SANDBOX-002",
                "name": "应用数据备份风险",
                "description": "应用未禁用敏感数据备份，可能导致数据泄露",
                "check": self._check_backup_configuration,
                "severity": "medium",
                "category": "DATA_SECURITY",
            },
            {
                "id": "SANDBOX-003",
                "name": "URL Scheme劫持风险",
                "description": "URL Scheme配置不安全，可能被其他应用劫持",
                "check": self._check_url_scheme_security,
                "severity": "medium",
                "category": "IPC_SECURITY",
            },
            {
                "id": "SANDBOX-004",
                "name": "应用组(App Groups)数据共享风险",
                "description": "应用组配置可能导致敏感数据共享给其他应用",
                "check": self._check_app_groups,
                "severity": "medium",
                "category": "DATA_SECURITY",
            },
            {
                "id": "SANDBOX-005",
                "name": "Keychain共享风险",
                "description": "钥匙串共享配置可能导致敏感凭证泄露",
                "check": self._check_keychain_sharing,
                "severity": "high",
                "category": "CREDENTIAL_SECURITY",
            },
            {
                "id": "SANDBOX-006",
                "name": "隐私权限处理风险",
                "description": "应用请求敏感权限，但缺乏明确的使用说明",
                "check": self._check_privacy_permissions,
                "severity": "high",
                "category": "PRIVACY",
            },
            {
                "id": "SANDBOX-007",
                "name": "iCloud数据同步风险",
                "description": "iCloud同步配置可能导致敏感数据泄露",
                "check": self._check_icloud_usage,
                "severity": "medium",
                "category": "DATA_SECURITY",
            },
            {
                "id": "SANDBOX-008",
                "name": "文件保护级别风险",
                "description": "文件保护级别配置不当，可能导致数据被访问",
                "check": self._check_file_protection,
                "severity": "medium",
                "category": "DATA_SECURITY",
            },
            {
                "id": "SANDBOX-009",
                "name": "应用扩展风险",
                "description": "应用扩展配置可能导致敏感功能暴露",
                "check": self._check_app_extensions,
                "severity": "low",
                "category": "EXTENSION_SECURITY",
            },
            {
                "id": "SANDBOX-010",
                "name": "Universal Links风险",
                "description": "Universal Links配置可能导致链接劫持",
                "check": self._check_universal_links,
                "severity": "medium",
                "category": "IPC_SECURITY",
            },
        ]

        # 高级规则 - 仅在启用高级检查时加载
        if self.enable_advanced_checks:
            advanced_rules = [
                {
                    "id": "SANDBOX-011",
                    "name": "跨应用数据共享风险",
                    "description": "应用可能通过剪贴板或文件共享等机制泄露敏感数据",
                    "check": self._check_cross_app_data_sharing,
                    "severity": "medium",
                    "category": "DATA_SECURITY",
                },
                {
                    "id": "SANDBOX-012",
                    "name": "自定义URL处理风险",
                    "description": "自定义URL处理可能导致注入攻击",
                    "check": self._check_custom_url_handling,
                    "severity": "medium",
                    "category": "IPC_SECURITY",
                },
                {
                    "id": "SANDBOX-013",
                    "name": "WebView安全风险",
                    "description": "WebView配置可能允许不安全的JavaScript执行或文件访问",
                    "check": self._check_webview_security,
                    "severity": "high",
                    "category": "WEB_SECURITY",
                },
            ]

            self.rules.extend(advanced_rules)

        logger.info(f"已加载 {len(self.rules)} 条沙盒安全规则")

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
                    # 注意: 这里我们实际上不能加载外部函数，所以实际应该有一个注册机制
                    # 这里仅作示例，实际实现需要更复杂的规则引擎
                    valid_rules.append(rule)

            self.rules.extend(valid_rules)
            logger.info(f"从 {rules_path} 加载了 {len(valid_rules)} 条自定义规则")

        except Exception as e:
            logger.error(f"加载自定义规则失败: {e}")

    def analyze_app(
        self, app_dir: str, info_plist_path: str, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析应用沙盒配置

        Args:
            app_dir: 应用目录
            info_plist_path: Info.plist文件路径
            options: 分析选项

        Returns:
            沙盒分析结果
        """
        if not self.initialized:
            self.initialize()

        logger.info("分析应用沙盒")
        options = options or {}

        # 读取Info.plist文件
        plist_data = {}
        if os.path.exists(info_plist_path):
            try:
                with open(info_plist_path, "rb") as f:
                    plist_data = plistlib.load(f)
            except Exception as e:
                logger.error(f"读取Info.plist出错: {e!s}")

        # 分析沙盒配置
        sandbox_results = {
            "data_storages": self._analyze_data_storages(plist_data),
            "inter_app_communication": self._analyze_inter_app_communication(plist_data),
            "privacy_permissions": self._analyze_privacy_permissions(plist_data),
            "backup_status": self._check_backup_status(plist_data),
            "findings": [],
        }

        # 应用所有规则
        for rule in self.rules:
            # 检查规则严重性是否达到阈值
            if self._severity_level(rule["severity"]) >= self._severity_level(
                self.severity_threshold
            ):
                try:
                    finding = rule["check"](app_dir, plist_data)
                    if finding:
                        finding["rule_id"] = rule["id"]
                        finding["rule_name"] = rule["name"]
                        finding["severity"] = rule["severity"]
                        finding["category"] = rule.get("category", "GENERAL")
                        if "description" not in finding:
                            finding["description"] = rule.get("description", "")
                        sandbox_results["findings"].append(finding)
                except Exception as e:
                    logger.error(f"执行规则 {rule['id']} 时出错: {e}")

        # 评估总体风险
        sandbox_results["risk_level"] = self._assess_overall_risk(sandbox_results["findings"])

        # 添加数量统计
        sandbox_results["permissions_count"] = len(
            sandbox_results["privacy_permissions"].get("permissions", {})
        )
        sandbox_results["findings_count"] = len(sandbox_results["findings"])

        return sandbox_results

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

    def _analyze_data_storages(self, plist_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析数据存储选项

        Args:
            plist_data: Info.plist内容

        Returns:
            数据存储分析结果
        """
        storages = {
            "app_container": True,  # 应用容器存储（默认启用）
            "icloud": False,  # iCloud存储
            "keychain": False,  # 钥匙串存储
            "app_groups": False,  # 应用组共享存储
            "file_sharing": False,  # 文件共享
        }

        # 检查iCloud使用
        if "UIFileSharingEnabled" in plist_data:
            storages["file_sharing"] = plist_data["UIFileSharingEnabled"]

        # 检查是否有iCloud相关功能
        if "NSUbiquitousContainers" in plist_data or "NSUbiquitousDisplaySet" in plist_data:
            storages["icloud"] = True

        # 检查钥匙串访问
        # 这需要检查代码级别的使用，通过Info.plist很难确定
        # 这里我们假设大多数应用都使用钥匙串
        storages["keychain"] = True

        # 检查是否支持应用组
        # 这通常在entitlements中指定，而不是Info.plist
        # 留作后续完善

        return storages

    def _analyze_inter_app_communication(self, plist_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析应用间通信选项

        Args:
            plist_data: Info.plist内容

        Returns:
            应用间通信分析结果
        """
        ipc = {
            "url_schemes": [],
            "universal_links": False,
            "app_groups": False,
            "extensions": [],
            "clipboard": True,  # 假设应用使用剪贴板（大多数应用都会）
        }

        # 检查URL Schemes
        if "CFBundleURLTypes" in plist_data:
            for url_type in plist_data["CFBundleURLTypes"]:
                if "CFBundleURLSchemes" in url_type:
                    ipc["url_schemes"].extend(url_type["CFBundleURLSchemes"])

        # 检查Universal Links (通过关联域名)
        # 这通常是在entitlements中指定的，而不是Info.plist

        # 检查应用扩展
        if "NSExtensionPointIdentifier" in plist_data:
            ipc["extensions"].append(
                {
                    "type": plist_data.get("NSExtensionPointIdentifier", "unknown"),
                    "attributes": plist_data.get("NSExtensionAttributes", {}),
                }
            )

        return ipc

    def _analyze_privacy_permissions(self, plist_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析隐私权限

        Args:
            plist_data: Info.plist内容

        Returns:
            隐私权限分析结果
        """
        # iOS隐私权限键
        privacy_keys = {
            "NSCameraUsageDescription": "相机",
            "NSMicrophoneUsageDescription": "麦克风",
            "NSPhotoLibraryUsageDescription": "照片",
            "NSPhotoLibraryAddUsageDescription": "照片存储",
            "NSLocationWhenInUseUsageDescription": "位置(使用时)",
            "NSLocationAlwaysUsageDescription": "位置(始终)",
            "NSLocationAlwaysAndWhenInUseUsageDescription": "位置(始终和使用时)",
            "NSContactsUsageDescription": "通讯录",
            "NSCalendarsUsageDescription": "日历",
            "NSRemindersUsageDescription": "提醒事项",
            "NSMotionUsageDescription": "运动与健身",
            "NSHealthUpdateUsageDescription": "健康数据更新",
            "NSHealthShareUsageDescription": "健康数据共享",
            "NSAppleMusicUsageDescription": "媒体库",
            "NSBluetoothPeripheralUsageDescription": "蓝牙",
            "NSBluetoothAlwaysUsageDescription": "蓝牙(始终)",
            "NSFaceIDUsageDescription": "Face ID",
            "NSSpeechRecognitionUsageDescription": "语音识别",
            "NSSiriUsageDescription": "Siri",
            "NSHomeKitUsageDescription": "HomeKit",
            "NSLocalNetworkUsageDescription": "本地网络",
        }

        permissions = {}

        # 提取权限
        for key, description in privacy_keys.items():
            if key in plist_data:
                permissions[description] = plist_data[key]

        # 分析权限敏感度
        sensitivity = {"high": [], "medium": [], "low": []}

        # 高敏感度权限
        high_sensitivity = [
            "相机",
            "麦克风",
            "位置(始终)",
            "位置(始终和使用时)",
            "通讯录",
            "健康数据更新",
            "健康数据共享",
            "Face ID",
        ]

        # 中等敏感度权限
        medium_sensitivity = [
            "照片",
            "位置(使用时)",
            "日历",
            "提醒事项",
            "运动与健身",
            "媒体库",
            "蓝牙",
            "蓝牙(始终)",
            "语音识别",
            "Siri",
        ]

        # 低敏感度权限
        low_sensitivity = ["照片存储", "本地网络", "HomeKit"]

        # 分类权限
        for perm in permissions:
            if perm in high_sensitivity:
                sensitivity["high"].append(perm)
            elif perm in medium_sensitivity:
                sensitivity["medium"].append(perm)
            elif perm in low_sensitivity:
                sensitivity["low"].append(perm)

        # 检查权限描述质量
        quality_analysis = self._analyze_permission_descriptions(permissions)

        return {
            "permissions": permissions,
            "sensitivity": sensitivity,
            "quality_analysis": quality_analysis,
            "count": len(permissions),
        }

    def _analyze_permission_descriptions(self, permissions: Dict[str, str]) -> Dict[str, Any]:
        """
        分析权限描述质量

        Args:
            permissions: 权限描述字典

        Returns:
            描述质量分析结果
        """
        quality = {"good": [], "generic": [], "poor": []}

        for perm, desc in permissions.items():
            if not desc:
                quality["poor"].append(perm)
                continue

            # 检查描述长度
            if len(desc) < 15:
                quality["poor"].append(perm)
            elif len(desc) > 40 and not any(
                generic in desc.lower() for generic in ["请允许", "需要访问", "我们需要"]
            ):
                quality["good"].append(perm)
            else:
                quality["generic"].append(perm)

        return quality

    def _check_backup_status(self, plist_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        检查应用备份状态

        Args:
            plist_data: Info.plist内容

        Returns:
            备份状态分析结果
        """
        backup_status = {
            "allows_backup": True,  # 默认允许备份
            "risk_level": "medium",
        }

        # 检查是否禁用备份
        if "NSAppNoBackup" in plist_data:
            backup_status["allows_backup"] = not plist_data.get("NSAppNoBackup", False)
            backup_status["risk_level"] = "low" if not backup_status["allows_backup"] else "medium"

        return backup_status

    def _check_ats_configuration(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查ATS配置

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        if "NSAppTransportSecurity" not in plist_data:
            return None

        ats = plist_data["NSAppTransportSecurity"]

        # 检查是否禁用ATS
        if ats.get("NSAllowsArbitraryLoads", False):
            return {
                "description": "应用禁用了App Transport Security (ATS)，允许任意HTTP加载，可能导致中间人攻击风险",
                "impact": "高",
                "recommendation": "建议启用ATS，并仅为特定需要的域名配置例外。避免使用NSAllowsArbitraryLoads设置。",
                "evidence": {
                    "file": "Info.plist",
                    "key": "NSAppTransportSecurity.NSAllowsArbitraryLoads",
                    "value": "true",
                },
            }

        # 检查例外域名
        exception_domains = ats.get("NSExceptionDomains", {})
        if exception_domains:
            for domain, settings in exception_domains.items():
                if settings.get("NSExceptionAllowsInsecureHTTPLoads", False):
                    return {
                        "description": f"应用为域名 '{domain}' 配置了HTTP加载例外，允许非安全HTTP连接",
                        "impact": "中",
                        "recommendation": "尽可能对所有域名使用HTTPS，避免配置HTTP加载例外。如必须使用HTTP，请确保不传输敏感数据。",
                        "evidence": {
                            "file": "Info.plist",
                            "key": f"NSAppTransportSecurity.NSExceptionDomains.{domain}.NSExceptionAllowsInsecureHTTPLoads",
                            "value": "true",
                        },
                    }

        return None

    def _check_backup_configuration(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查备份配置

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 检查是否未禁用备份
        if not plist_data.get("NSAppNoBackup", False):
            return {
                "description": "应用未禁用iTunes备份，可能导致敏感数据通过备份泄露",
                "impact": "中",
                "recommendation": "对存储敏感数据的文件使用NSFileProtectionComplete保护，或使用NSURLIsExcludedFromBackupKey属性排除敏感文件备份。",
                "evidence": {"file": "Info.plist", "issue": "缺少NSAppNoBackup设置或设置为false"},
            }

        return None

    def _check_url_scheme_security(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查URL Scheme安全性

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 检查是否定义了URL Schemes
        if "CFBundleURLTypes" not in plist_data:
            return None

        url_types = plist_data["CFBundleURLTypes"]
        for url_type in url_types:
            schemes = url_type.get("CFBundleURLSchemes", [])
            for scheme in schemes:
                # 检查是否为通用或简单的scheme，可能被劫持
                if scheme.lower() in ["app", "login", "auth", "token", "oauth", "payment", "pay"]:
                    return {
                        "description": f"应用使用通用URL Scheme '{scheme}'，可能被其他应用劫持",
                        "impact": "中",
                        "recommendation": "使用较为独特的URL Scheme名称，避免使用通用名称。考虑实现额外的请求验证机制，或使用Universal Links替代。",
                        "evidence": {
                            "file": "Info.plist",
                            "key": "CFBundleURLSchemes",
                            "value": scheme,
                        },
                    }

        return None

    def _check_app_groups(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查应用组配置

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 应用组通常在entitlements中定义，而不是Info.plist
        # 此处为示例检查，实际实现应检查entitlements文件
        return None

    def _check_keychain_sharing(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查钥匙串共享配置

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 钥匙串共享通常在entitlements中定义，而不是Info.plist
        # 此处为示例检查，实际实现应检查entitlements文件
        return None

    def _check_privacy_permissions(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查隐私权限使用

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 查找有可能存在隐私问题的权限
        high_risk_permissions = [
            "NSLocationAlwaysUsageDescription",
            "NSLocationAlwaysAndWhenInUseUsageDescription",
            "NSCameraUsageDescription",
            "NSMicrophoneUsageDescription",
            "NSContactsUsageDescription",
            "NSFaceIDUsageDescription",
        ]

        for permission in high_risk_permissions:
            if permission in plist_data:
                description = plist_data.get(permission, "")

                # 检查描述是否充分详细
                if len(description) < 20 or description in ["", "请允许访问", "应用需要此权限"]:
                    return {
                        "description": f"应用请求高风险权限 '{permission.replace('UsageDescription', '')}'，但未提供充分详细的使用目的说明",
                        "impact": "高",
                        "recommendation": "为每个请求的敏感权限提供详细、具体的使用目的说明，让用户了解如何使用其数据。避免使用通用或空白描述。",
                        "evidence": {"file": "Info.plist", "key": permission, "value": description},
                    }

        return None

    def _check_icloud_usage(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查iCloud使用

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # iCloud使用通常在entitlements中定义，而不是Info.plist
        # 此处为示例检查
        if "NSUbiquitousContainers" in plist_data:
            return {
                "description": "应用配置了iCloud容器，但可能缺乏加密保护，敏感数据可能以明文形式存储在iCloud中",
                "impact": "中",
                "recommendation": "确保存储在iCloud中的敏感数据经过加密。考虑使用NSFileProtectionCompleteUntilFirstUserAuthentication保护级别。",
                "evidence": {
                    "file": "Info.plist",
                    "key": "NSUbiquitousContainers",
                    "issue": "配置了iCloud容器但可能缺乏加密保护",
                },
            }

        return None

    def _check_file_protection(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查文件保护级别

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 文件保护通常在代码级别实现，难以通过静态分析确定
        # 此处为示例检查
        if plist_data.get("UIFileSharingEnabled", False):
            return {
                "description": "应用启用了文件共享功能，可能导致敏感数据通过iTunes访问",
                "impact": "中",
                "recommendation": "如果应用处理敏感数据，建议禁用UIFileSharingEnabled或确保共享目录中不存储敏感数据。对需要保护的文件使用适当的文件保护级别。",
                "evidence": {"file": "Info.plist", "key": "UIFileSharingEnabled", "value": "true"},
            }

        return None

    def _check_app_extensions(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查应用扩展安全性

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 检查应用扩展
        if "NSExtensionPointIdentifier" in plist_data:
            extension_point = plist_data.get("NSExtensionPointIdentifier", "")

            # 检查键盘扩展
            if "keyboard" in extension_point.lower():
                if not plist_data.get("NSExtensionAttributes", {}).get("RequestsOpenAccess", False):
                    # 这实际上是安全的做法，不应该报告为问题
                    return None
                return {
                    "description": "键盘扩展请求完全访问权限，可能导致用户输入数据泄露",
                    "impact": "高",
                    "recommendation": "除非绝对必要，否则避免请求键盘扩展的完全访问权限。确保在隐私政策中明确说明数据使用方式。",
                    "evidence": {
                        "file": "Info.plist",
                        "key": "NSExtensionAttributes.RequestsOpenAccess",
                        "value": "true",
                    },
                }

            # 检查共享扩展
            if "sharing" in extension_point.lower():
                return {
                    "description": "应用实现了共享扩展，可能处理来自其他应用的敏感数据",
                    "impact": "低",
                    "recommendation": "确保共享扩展安全处理接收到的数据，避免数据泄露或注入攻击。实现适当的数据验证和沙盒化处理。",
                    "evidence": {
                        "file": "Info.plist",
                        "key": "NSExtensionPointIdentifier",
                        "value": extension_point,
                    },
                }

        return None

    def _check_universal_links(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查Universal Links配置

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # Universal Links通常在entitlements中定义，而不是Info.plist
        # 此处为示例检查，实际实现应检查entitlements文件和apple-app-site-association文件
        return None

    def _check_cross_app_data_sharing(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查跨应用数据共享

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 这需要更复杂的分析，此处为示例检查
        if plist_data.get("UIFileSharingEnabled", False) and plist_data.get(
            "LSSupportsOpeningDocumentsInPlace", False
        ):
            return {
                "description": "应用启用了文件共享和就地打开文档功能，可能导致敏感数据被其他应用访问",
                "impact": "中",
                "recommendation": "谨慎使用UIFileSharingEnabled和LSSupportsOpeningDocumentsInPlace组合。对敏感文件实施加密和访问控制。",
                "evidence": {
                    "file": "Info.plist",
                    "issues": [
                        "UIFileSharingEnabled = true",
                        "LSSupportsOpeningDocumentsInPlace = true",
                    ],
                },
            }

        return None

    def _check_custom_url_handling(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查自定义URL处理安全性

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 这需要代码级别分析，此处为示例检查
        if "CFBundleURLTypes" in plist_data:
            return {
                "description": "应用实现了自定义URL Scheme处理，但可能缺乏充分的输入验证",
                "impact": "中",
                "recommendation": "确保对通过URL Scheme接收的所有参数进行严格验证，防止注入攻击。实现额外的身份验证机制，验证URL来源。",
                "evidence": {
                    "file": "Info.plist",
                    "key": "CFBundleURLTypes",
                    "issue": "需要检查URL处理代码是否实现了安全验证",
                },
            }

        return None

    def _check_webview_security(
        self, app_dir: str, plist_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        检查WebView安全配置

        Args:
            app_dir: 应用目录
            plist_data: Info.plist内容

        Returns:
            发现的问题或None
        """
        # 这需要代码级别分析，此处为示例检查
        # 检查是否禁用ATS，这可能影响WebView安全性
        if plist_data.get("NSAppTransportSecurity", {}).get("NSAllowsArbitraryLoads", False):
            return {
                "description": "应用禁用了ATS且可能使用WebView，这可能导致WebView加载不安全的内容",
                "impact": "高",
                "recommendation": "启用ATS，并为WebView实现额外的安全配置。禁用WebView中的不安全功能，如JavaScript文件访问和不受信任的HTTPS证书。",
                "evidence": {
                    "file": "Info.plist",
                    "key": "NSAppTransportSecurity.NSAllowsArbitraryLoads",
                    "value": "true",
                },
            }

        return None

    def _assess_overall_risk(self, findings: List[Dict[str, Any]]) -> str:
        """
        评估总体风险级别

        Args:
            findings: 发现的问题列表

        Returns:
            风险级别
        """
        if not findings:
            return "low"

        for finding in findings:
            if finding.get("severity") == "critical":
                return "critical"

        for finding in findings:
            if finding.get("severity") == "high":
                return "high"

        for finding in findings:
            if finding.get("severity") == "medium":
                return "medium"

        return "low"


if __name__ == "__main__":
    # 简单命令行接口
    import argparse

    parser = argparse.ArgumentParser(description="iOS应用沙盒分析器")
    parser.add_argument("app_dir", help="解压的应用目录")
    parser.add_argument("--plist", help="Info.plist文件路径 (默认为<app_dir>/Info.plist)")
    parser.add_argument("--output", help="输出文件路径")
    parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="low",
        help="最低严重性阈值",
    )
    parser.add_argument("--advanced", action="store_true", help="启用高级检查")

    args = parser.parse_args()

    # 设置Info.plist路径
    info_plist_path = args.plist if args.plist else os.path.join(args.app_dir, "Info.plist")

    # 创建沙盒分析管理器
    sandbox_analyzer = SandboxAnalysisManager(
        {"rule_severity_threshold": args.severity, "enable_advanced_checks": args.advanced}
    )

    try:
        # 初始化沙盒分析管理器
        if not sandbox_analyzer.initialize():
            print("初始化沙盒分析管理器失败")
            sys.exit(1)

        # 分析应用沙盒
        results = sandbox_analyzer.analyze_app(args.app_dir, info_plist_path)

        # 输出结果
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2)
            print(f"分析结果已保存到: {args.output}")
        else:
            # 打印简单摘要
            print("应用沙盒分析结果:")
            print(f"总体风险级别: {results['risk_level'].upper()}")
            print(f"发现问题数量: {len(results['findings'])}")
            print(f"权限请求数量: {results['permissions_count']}")

            # 输出问题摘要
            if results["findings"]:
                print("\n发现的问题:")
                for i, finding in enumerate(results["findings"], 1):
                    print(
                        f"{i}. [{finding.get('severity', '').upper()}] {finding.get('rule_name', '未知问题')}"
                    )
                    print(f"   描述: {finding.get('description', '无描述')}")
                    if "recommendation" in finding:
                        print(f"   建议: {finding['recommendation']}")
                    print()

    except Exception as e:
        print(f"分析失败: {e!s}")
        sys.exit(1)
