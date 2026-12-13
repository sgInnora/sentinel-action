#!/usr/bin/env python3
"""
iOS 17+ 沙盒安全规则和检测模式

提供针对iOS 17和更高版本的沙盒安全规则和检测模式。
包括新的隐私保护功能、权限更改和安全措施。

作者: Claude
日期: 2025-05-01
版本: 0.1.0
"""

import json
import logging
import os
import re
from enum import Enum
from typing import Any, Dict, List, Optional


# 配置日志
logger = logging.getLogger(__name__)


class iOS17FeatureType(Enum):
    """iOS 17+ 特性类型枚举"""

    COMMUNICATION_SAFETY = "communication_safety"  # 通讯安全扩展
    SENSITIVE_CONTENT_ANALYSIS = "sensitive_content_analysis"  # 敏感内容分析
    PRIVACY_MANIFEST = "privacy_manifest"  # 隐私清单
    PASSKEYS_SUPPORT = "passkeys_support"  # 通行密钥支持
    JOURNAL_APP_INTEGRATION = "journal_app_integration"  # Journal应用集成
    LINK_TRACKING_PROTECTION = "link_tracking_protection"  # 链接跟踪保护
    AUTOFILL_EXPANSION = "autofill_expansion"  # 自动填充扩展
    LOCK_DOWN_MODE = "lock_down_mode"  # 锁定模式兼容性
    SCREEN_SHARING_PRIVACY = "screen_sharing_privacy"  # 屏幕共享隐私
    PHOTO_PICKER_ENHANCEMENTS = "photo_picker_enhancements"  # 照片选择器增强
    ADVANCED_DATA_PROTECTION = "advanced_data_protection"  # 高级数据保护
    NAME_DROP_FEATURE = "name_drop_feature"  # 名片快传功能


class iOS17Rule:
    """iOS 17+ 安全规则"""

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        feature_type: iOS17FeatureType,
        severity: str,
        check_function: callable,
    ):
        """
        初始化规则

        参数:
            rule_id: 规则ID
            name: 规则名称
            description: 规则描述
            feature_type: 特性类型
            severity: 严重性级别
            check_function: 检查函数
        """
        self.rule_id = rule_id
        self.name = name
        self.description = description
        self.feature_type = feature_type
        self.severity = severity
        self.check_function = check_function

    def check(
        self, app_bundle_path: str, sandbox_path: str, info_plist: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        """
        执行规则检查

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容（如果已加载）

        返回:
            发现的问题或None
        """
        try:
            # 加载Info.plist（如果未提供）
            if info_plist is None and app_bundle_path:
                info_plist_path = os.path.join(app_bundle_path, "Info.plist")
                if os.path.exists(info_plist_path):
                    try:
                        import plistlib

                        with open(info_plist_path, "rb") as f:
                            info_plist = plistlib.load(f)
                    except Exception as e:
                        logger.error(f"读取Info.plist出错: {e}")
                        info_plist = {}

            # 调用检查函数
            return self.check_function(app_bundle_path, sandbox_path, info_plist, self)

        except Exception as e:
            logger.error(f"执行规则 {self.rule_id} 检查时出错: {e}")
            return None


class iOS17RuleEngine:
    """iOS 17+ 规则引擎"""

    def __init__(self) -> None:
        """初始化规则引擎"""
        self.rules = []
        self._init_rules()

    def _init_rules(self) -> None:
        """初始化规则集"""
        # 隐私清单规则
        self.rules.append(
            iOS17Rule(
                rule_id="IOS17-PRIVACY-001",
                name="缺少隐私清单文件",
                description="iOS 17+鼓励应用提供隐私清单文件，声明数据使用意图",
                feature_type=iOS17FeatureType.PRIVACY_MANIFEST,
                severity="high",
                check_function=self._check_privacy_manifest,
            )
        )

        # 通行密钥支持规则
        self.rules.append(
            iOS17Rule(
                rule_id="IOS17-PASSKEYS-001",
                name="不支持通行密钥",
                description="应用可能不支持iOS 17的通行密钥功能",
                feature_type=iOS17FeatureType.PASSKEYS_SUPPORT,
                severity="medium",
                check_function=self._check_passkeys_support,
            )
        )

        # 链接跟踪保护规则
        self.rules.append(
            iOS17Rule(
                rule_id="IOS17-LINK-TRACKING-001",
                name="链接跟踪处理",
                description="应用应处理iOS 17的链接跟踪保护机制",
                feature_type=iOS17FeatureType.LINK_TRACKING_PROTECTION,
                severity="medium",
                check_function=self._check_link_tracking_protection,
            )
        )

        # 锁定模式兼容性规则
        self.rules.append(
            iOS17Rule(
                rule_id="IOS17-LOCKDOWN-001",
                name="锁定模式兼容性",
                description="应用应确保在锁定模式下正常工作",
                feature_type=iOS17FeatureType.LOCK_DOWN_MODE,
                severity="medium",
                check_function=self._check_lockdown_mode_compatibility,
            )
        )

        # 屏幕共享隐私规则
        self.rules.append(
            iOS17Rule(
                rule_id="IOS17-SCREEN-SHARING-001",
                name="屏幕共享隐私保护",
                description="应用应适配iOS 17的屏幕共享隐私保护机制",
                feature_type=iOS17FeatureType.SCREEN_SHARING_PRIVACY,
                severity="high",
                check_function=self._check_screen_sharing_privacy,
            )
        )

        # 高级数据保护规则
        self.rules.append(
            iOS17Rule(
                rule_id="IOS17-ADP-001",
                name="高级数据保护兼容性",
                description="应用应适配iOS 17的高级数据保护功能",
                feature_type=iOS17FeatureType.ADVANCED_DATA_PROTECTION,
                severity="high",
                check_function=self._check_advanced_data_protection,
            )
        )

        # 通讯安全扩展规则
        self.rules.append(
            iOS17Rule(
                rule_id="IOS17-COMM-SAFETY-001",
                name="通讯安全扩展功能",
                description="消息类应用应支持iOS 17的通讯安全扩展功能",
                feature_type=iOS17FeatureType.COMMUNICATION_SAFETY,
                severity="medium",
                check_function=self._check_communication_safety,
            )
        )

        # 敏感内容分析规则
        self.rules.append(
            iOS17Rule(
                rule_id="IOS17-SENSITIVE-CONTENT-001",
                name="敏感内容分析处理",
                description="应用应适当处理iOS 17的敏感内容分析功能",
                feature_type=iOS17FeatureType.SENSITIVE_CONTENT_ANALYSIS,
                severity="medium",
                check_function=self._check_sensitive_content_analysis,
            )
        )

    def run_checks(self, app_bundle_path: str, sandbox_path: str) -> List[Dict[str, Any]]:
        """
        运行所有规则检查

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径

        返回:
            发现的问题列表
        """
        findings = []

        # 加载Info.plist
        info_plist = None
        if app_bundle_path:
            info_plist_path = os.path.join(app_bundle_path, "Info.plist")
            if os.path.exists(info_plist_path):
                try:
                    import plistlib

                    with open(info_plist_path, "rb") as f:
                        info_plist = plistlib.load(f)
                except Exception as e:
                    logger.error(f"读取Info.plist出错: {e}")

        # 运行所有规则
        for rule in self.rules:
            result = rule.check(app_bundle_path, sandbox_path, info_plist)
            if result:
                # 添加规则信息
                result["rule_id"] = rule.rule_id
                result["rule_name"] = rule.name
                result["description"] = result.get("description", rule.description)
                result["severity"] = rule.severity
                result["feature_type"] = rule.feature_type.value

                findings.append(result)

        return findings

    def _check_privacy_manifest(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS17Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查隐私清单文件

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not app_bundle_path:
            return None

        # 检查隐私清单文件是否存在
        privacy_manifest_path = os.path.join(app_bundle_path, "PrivacyInfo.xcprivacy")

        if not os.path.exists(privacy_manifest_path):
            # 尝试其他可能的路径
            alt_paths = [
                os.path.join(app_bundle_path, "PrivacyManifest.plist"),
                os.path.join(app_bundle_path, "PrivacyInfo.plist"),
            ]

            found = False
            for path in alt_paths:
                if os.path.exists(path):
                    found = True
                    break

            if not found:
                return {
                    "description": "应用缺少iOS 17推荐的隐私清单文件",
                    "impact": "用户和系统可能无法准确了解应用的数据使用意图",
                    "recommendation": "添加PrivacyInfo.xcprivacy文件，声明应用的数据使用目的和访问的API类别",
                    "evidence": {
                        "missing_file": "PrivacyInfo.xcprivacy",
                        "checked_paths": [privacy_manifest_path] + alt_paths,
                    },
                }

        return None

    def _check_passkeys_support(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS17Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查通行密钥支持

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not app_bundle_path:
            return None

        # 检查是否有身份验证功能但未支持通行密钥
        has_auth_feature = False
        supports_passkeys = False

        # 在二进制文件中搜索身份验证API
        app_name = os.path.basename(app_bundle_path).replace(".app", "")
        binary_path = os.path.join(app_bundle_path, app_name)

        if os.path.exists(binary_path) and os.path.isfile(binary_path):
            try:
                from src.utils.binary_strings import extract_strings_from_file

                content = "\n".join(extract_strings_from_file(binary_path))

                # 身份验证相关API
                auth_apis = [
                    "login",
                    "Login",
                    "LOGIN",
                    "authenticate",
                    "Authenticate",
                    "signIn",
                    "SignIn",
                    "password",
                    "Password",
                    "credential",
                    "Credential",
                ]

                # 通行密钥相关API
                passkey_apis = [
                    "ASAuthorizationPlatformPublicKeyCredentialProvider",
                    "ASAuthorizationSecurityKeyPublicKeyCredentialProvider",
                    "ASAuthorizationPublicKeyCredentialRegistration",
                    "ASAuthorizationPublicKeyCredentialAssertion",
                    "passkey",
                    "Passkey",
                ]

                # 查找身份验证API
                for api in auth_apis:
                    if api in content:
                        has_auth_feature = True
                        break

                # 查找通行密钥API
                for api in passkey_apis:
                    if api in content:
                        supports_passkeys = True
                        break

                if has_auth_feature and not supports_passkeys:
                    return {
                        "description": "应用可能包含身份验证功能但未支持通行密钥",
                        "impact": "用户无法使用iOS 17的通行密钥功能进行无密码身份验证",
                        "recommendation": "实施对通行密钥的支持，使用ASAuthorizationController和相关的通行密钥提供者",
                        "evidence": {
                            "has_auth_feature": True,
                            "supports_passkeys": False,
                            "file": os.path.basename(binary_path),
                        },
                    }

            except Exception as e:
                logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_link_tracking_protection(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS17Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查链接跟踪保护

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not app_bundle_path:
            return None

        # 在二进制文件中搜索URL处理API
        app_name = os.path.basename(app_bundle_path).replace(".app", "")
        binary_path = os.path.join(app_bundle_path, app_name)

        if os.path.exists(binary_path) and os.path.isfile(binary_path):
            try:
                from src.utils.binary_strings import extract_strings_from_file

                content = "\n".join(extract_strings_from_file(binary_path))

                # URL处理和跟踪相关模式
                url_tracking_patterns = [
                    "utm_source",
                    "utm_medium",
                    "utm_campaign",
                    "fbclid",
                    "gclid",
                    "twclid",
                    "msclkid",
                    "ctid",
                    "dicbo",
                    "igshid",
                    "mc_eid",
                ]

                # 查找URL跟踪模式
                found_patterns = []
                for pattern in url_tracking_patterns:
                    if pattern in content:
                        found_patterns.append(pattern)

                if found_patterns:
                    return {
                        "description": "应用可能依赖被iOS 17链接跟踪保护机制移除的URL参数",
                        "impact": "应用处理链接时可能无法访问跟踪参数，导致分析或功能失效",
                        "recommendation": "确保应用不依赖链接中的跟踪参数进行关键功能，并实施替代分析方法",
                        "evidence": {
                            "found_patterns": found_patterns,
                            "file": os.path.basename(binary_path),
                        },
                    }

            except Exception as e:
                logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_lockdown_mode_compatibility(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS17Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查锁定模式兼容性

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not app_bundle_path or not info_plist:
            return None

        # 检查可能在锁定模式下受限的功能
        lockdown_restricted_features = []

        # Web内容和JIT
        if info_plist.get("WKAppBoundDomains") or info_plist.get(
            "NSAllowsArbitraryLoadsInWebContent"
        ):
            lockdown_restricted_features.append("Web内容加载")

        # 共享表与协作
        if "NSUserActivityTypes" in info_plist:
            lockdown_restricted_features.append("NSUserActivity和通用链接")

        # 在二进制文件中搜索可能受锁定模式影响的API
        app_name = os.path.basename(app_bundle_path).replace(".app", "")
        binary_path = os.path.join(app_bundle_path, app_name)

        if os.path.exists(binary_path) and os.path.isfile(binary_path):
            try:
                from src.utils.binary_strings import extract_strings_from_file

                content = "\n".join(extract_strings_from_file(binary_path))

                # 可能受锁定模式影响的API
                lockdown_affected_apis = {
                    "JavaScriptCore": "JavaScriptCore JIT编译",
                    "WKWebView": "Web内容",
                    "SFSafariViewController": "Safari视图",
                    "SharePlay": "SharePlay功能",
                    "CKShare": "CloudKit共享",
                    "UIDocument": "文档交互",
                    "MLModel": "机器学习模型",
                    "VNRecognize": "视觉识别",
                    "SFSpeechRecognizer": "语音识别",
                }

                # 查找可能受影响的API
                for api, feature in lockdown_affected_apis.items():
                    if api in content and feature not in lockdown_restricted_features:
                        lockdown_restricted_features.append(feature)

                if lockdown_restricted_features:
                    return {
                        "description": "应用使用的功能可能在锁定模式下受限",
                        "impact": "当用户启用锁定模式时，应用的某些功能可能无法正常工作",
                        "recommendation": "实施优雅的降级机制，检测锁定模式并提供替代功能",
                        "evidence": {
                            "affected_features": lockdown_restricted_features,
                            "file": os.path.basename(binary_path),
                        },
                    }

            except Exception as e:
                logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_screen_sharing_privacy(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS17Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查屏幕共享隐私保护

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not app_bundle_path:
            return None

        # 在二进制文件中搜索屏幕共享相关API和私有API
        app_name = os.path.basename(app_bundle_path).replace(".app", "")
        binary_path = os.path.join(app_bundle_path, app_name)

        if os.path.exists(binary_path) and os.path.isfile(binary_path):
            try:
                from src.utils.binary_strings import extract_strings_from_file

                content = "\n".join(extract_strings_from_file(binary_path))

                # 屏幕共享相关API
                screen_sharing_apis = [
                    "RPSystemBroadcastPickerView",
                    "RPBroadcastActivityController",
                    "RPBroadcastController",
                    "RPScreenRecorder",
                    "broadcastStarted",
                    "startBroadcastWithHandler",
                    "processSampleBuffer",
                ]

                # 可能绕过屏幕共享隐私的私有API
                privacy_bypass_apis = [
                    "UIGetScreenImage",
                    "_UICreateScreenImage",
                    "UIGraphicsGetImageFromCurrentImageContext",
                    "CAWindowServerCreateWindow",
                    "GSCapture",
                    "UIWindow.screen",
                ]

                # 查找屏幕共享API
                has_screen_sharing = False
                for api in screen_sharing_apis:
                    if api in content:
                        has_screen_sharing = True
                        break

                # 查找潜在的隐私绕过API
                found_bypass_apis = []
                for api in privacy_bypass_apis:
                    if api in content:
                        found_bypass_apis.append(api)

                if has_screen_sharing and found_bypass_apis:
                    return {
                        "description": "应用使用屏幕共享功能并可能尝试绕过iOS 17的屏幕共享隐私保护",
                        "impact": "可能在用户不知情的情况下捕获敏感屏幕内容",
                        "recommendation": "仅使用公开的屏幕共享API，尊重用户隐私选择，不使用私有API绕过隐私保护",
                        "evidence": {
                            "has_screen_sharing": True,
                            "potential_bypass_apis": found_bypass_apis,
                            "file": os.path.basename(binary_path),
                        },
                    }

            except Exception as e:
                logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_advanced_data_protection(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS17Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查高级数据保护兼容性

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not app_bundle_path:
            return None

        # 在二进制文件中搜索Keychain和文件保护API
        app_name = os.path.basename(app_bundle_path).replace(".app", "")
        binary_path = os.path.join(app_bundle_path, app_name)

        if os.path.exists(binary_path) and os.path.isfile(binary_path):
            try:
                from src.utils.binary_strings import extract_strings_from_file

                content = "\n".join(extract_strings_from_file(binary_path))

                # 低保护级别的Keychain和文件保护API
                insecure_protection_apis = [
                    "kSecAttrAccessibleAfterFirstUnlock",
                    "kSecAttrAccessibleAlways",
                    "NSURLIsExcludedFromBackupKey",
                    "NSFileProtectionNone",
                    "NSFileProtectionCompleteUntilFirstUserAuthentication",
                    "useProtectionClass:",
                ]

                # 云同步相关API
                cloud_sync_apis = [
                    "NSUbiquitousKeyValueStore",
                    "CKContainer",
                    "CKDatabase",
                    "CloudKit",
                    "NSPersistentCloudKitContainer",
                ]

                # 查找不安全保护API
                found_insecure_apis = []
                for api in insecure_protection_apis:
                    if api in content:
                        found_insecure_apis.append(api)

                # 检查是否使用云同步
                has_cloud_sync = False
                for api in cloud_sync_apis:
                    if api in content:
                        has_cloud_sync = True
                        break

                if found_insecure_apis and has_cloud_sync:
                    return {
                        "description": "应用使用iCloud同步但可能不兼容高级数据保护",
                        "impact": "当用户启用高级数据保护时，应用的数据同步可能失败或数据可能暴露在保护范围之外",
                        "recommendation": "使用高保护级别的Keychain和文件保护API，确保敏感数据使用最高级别的加密保护",
                        "evidence": {
                            "insecure_protection_apis": found_insecure_apis,
                            "has_cloud_sync": True,
                            "file": os.path.basename(binary_path),
                        },
                    }

            except Exception as e:
                logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_communication_safety(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS17Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查通讯安全扩展功能

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not app_bundle_path or not info_plist:
            return None

        # 检查是否是消息类应用
        is_messaging_app = False

        # 检查常见消息类应用的URL方案和权限
        if "CFBundleURLTypes" in info_plist:
            url_schemes = []
            for url_type in info_plist["CFBundleURLTypes"]:
                if "CFBundleURLSchemes" in url_type:
                    url_schemes.extend(url_type["CFBundleURLSchemes"])

            messaging_schemes = [
                "sms",
                "message",
                "chat",
                "whatsapp",
                "telegram",
                "slack",
                "wechat",
                "line",
            ]
            for scheme in url_schemes:
                if scheme.lower() in messaging_schemes:
                    is_messaging_app = True
                    break

        # 检查消息通知权限
        if "NSUserNotificationAlertStyle" in info_plist or "NSUserNotificationType" in info_plist:
            is_messaging_app = True

        # 在二进制文件中搜索消息相关API
        if not is_messaging_app:
            app_name = os.path.basename(app_bundle_path).replace(".app", "")
            binary_path = os.path.join(app_bundle_path, app_name)

            if os.path.exists(binary_path) and os.path.isfile(binary_path):
                try:
                    from src.utils.binary_strings import extract_strings_from_file

                    content = "\n".join(extract_strings_from_file(binary_path))

                    # 消息相关API
                    messaging_apis = [
                        "MFMessageComposeViewController",
                        "UIApplicationLaunchOptionsRemoteNotificationKey",
                        "didReceiveMessage",
                        "sendMessage",
                        "chatRoom",
                        "conversation",
                    ]

                    # 查找消息相关API
                    for api in messaging_apis:
                        if api in content:
                            is_messaging_app = True
                            break

                except Exception as e:
                    logger.warning(f"检查二进制文件时出错: {e}")

        # 检查是否支持通讯安全扩展
        if is_messaging_app:
            # 在二进制文件中搜索通讯安全API
            app_name = os.path.basename(app_bundle_path).replace(".app", "")
            binary_path = os.path.join(app_bundle_path, app_name)

            if os.path.exists(binary_path) and os.path.isfile(binary_path):
                try:
                    from src.utils.binary_strings import extract_strings_from_file

                    content = "\n".join(extract_strings_from_file(binary_path))

                    # 通讯安全相关API
                    safety_apis = [
                        "CSAnalyzerResult",
                        "CSAnalyzer",
                        "CommunicationSafety",
                        "sensitiveContent",
                        "SCSensitiveContent",
                    ]

                    # 查找通讯安全API
                    supports_safety = False
                    for api in safety_apis:
                        if api in content:
                            supports_safety = True
                            break

                    if not supports_safety:
                        return {
                            "description": "消息类应用未支持iOS 17的通讯安全扩展功能",
                            "impact": "用户无法获得保护敏感内容的通讯安全功能",
                            "recommendation": "实施对通讯安全API的支持，集成CommunicationSafety框架",
                            "evidence": {
                                "is_messaging_app": True,
                                "supports_safety": False,
                                "file": os.path.basename(binary_path),
                            },
                        }

                except Exception as e:
                    logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_sensitive_content_analysis(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS17Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查敏感内容分析处理

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not app_bundle_path:
            return None

        # 在二进制文件中搜索图像分析相关API
        app_name = os.path.basename(app_bundle_path).replace(".app", "")
        binary_path = os.path.join(app_bundle_path, app_name)

        if os.path.exists(binary_path) and os.path.isfile(binary_path):
            try:
                from src.utils.binary_strings import extract_strings_from_file

                content = "\n".join(extract_strings_from_file(binary_path))

                # 图像分析API
                image_analysis_apis = [
                    "VNDetect",
                    "VNRequestHandler",
                    "VNCoreML",
                    "MLModel",
                    "VNClassify",
                    "UIImageAnalysis",
                    "ImageAnalysisInteraction",
                ]

                # 敏感内容分析API
                sensitive_content_apis = [
                    "SCSensitive",
                    "SCAnalyzer",
                    "SCImage",
                    "SensitiveContentAnalysis",
                    "SensitiveContentLevels",
                ]

                # 查找图像分析API
                has_image_analysis = False
                for api in image_analysis_apis:
                    if api in content:
                        has_image_analysis = True
                        break

                # 查找敏感内容分析API
                handles_sensitive_content = False
                for api in sensitive_content_apis:
                    if api in content:
                        handles_sensitive_content = True
                        break

                if has_image_analysis and not handles_sensitive_content:
                    return {
                        "description": "应用进行图像分析但可能未处理iOS 17的敏感内容分析功能",
                        "impact": "应用可能无法识别或适当处理敏感内容，造成不适当的内容暴露",
                        "recommendation": "实施SensitiveContentAnalysis框架，识别并适当处理敏感内容",
                        "evidence": {
                            "has_image_analysis": True,
                            "handles_sensitive_content": False,
                            "file": os.path.basename(binary_path),
                        },
                    }

            except Exception as e:
                logger.warning(f"检查二进制文件时出错: {e}")

        return None


# 简单的测试示例
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="iOS 17+ 沙盒安全规则检查")
    parser.add_argument("app_bundle_path", help="应用包路径")
    parser.add_argument("sandbox_path", help="沙盒路径")
    parser.add_argument("--output", help="输出文件路径")

    args = parser.parse_args()

    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    # 创建规则引擎
    engine = iOS17RuleEngine()

    # 运行检查
    findings = engine.run_checks(args.app_bundle_path, args.sandbox_path)

    # 输出结果
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(findings, f, indent=2)
        print(f"检查结果已保存到: {args.output}")
    else:
        print(json.dumps(findings, indent=2))
