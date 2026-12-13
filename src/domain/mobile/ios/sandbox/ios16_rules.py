#!/usr/bin/env python3
"""
iOS 16+ 沙盒安全规则和检测模式

提供针对iOS 16和更高版本的沙盒安全规则和检测模式。
包括新的隐私保护功能、权限更改和容器化限制。

作者: Claude
日期: 2025-05-28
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


class iOS16FeatureType(Enum):
    """iOS 16+ 特性类型枚举"""

    PRIVACY_ACCESS_API = "privacy_access_api"  # 隐私访问API类别
    CONTAINER_ACCESS = "container_access"  # 容器访问限制
    FILE_PROVIDER_DOMAIN = "file_provider_domain"  # 文件提供者域
    APP_PRIVACY_REPORT = "app_privacy_report"  # 应用隐私报告
    APP_INTENT = "app_intent"  # 应用意图
    PASTEBOARD_ACCESS = "pasteboard_access"  # 剪贴板访问通知
    LOCATION_ACCURACY = "location_accuracy"  # 精确位置控制
    PHOTOS_LIMITED_LIBRARY = "photos_limited_library"  # 照片库有限访问
    FOCUS_MODE = "focus_mode"  # 专注模式集成
    PUSH_TO_TALK = "push_to_talk"  # 按住说话权限
    SHARED_WITH_YOU = "shared_with_you"  # "与你共享"功能
    LIVE_TEXT_API = "live_text_api"  # 实况文本API
    SCREEN_CAPTURE_API = "screen_capture_api"  # 屏幕捕获API


class iOS16Rule:
    """iOS 16+ 安全规则"""

    def __init__(
        self,
        rule_id: str,
        name: str,
        description: str,
        feature_type: iOS16FeatureType,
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


class iOS16RuleEngine:
    """iOS 16+ 规则引擎"""

    def __init__(self) -> None:
        """初始化规则引擎"""
        self.rules = []
        self._init_rules()

    def _init_rules(self) -> None:
        """初始化规则集"""
        # 隐私访问API类别规则
        self.rules.append(
            iOS16Rule(
                rule_id="IOS16-PRIVACY-001",
                name="缺少隐私访问API声明",
                description="iOS 16+要求应用声明使用的隐私访问API类别",
                feature_type=iOS16FeatureType.PRIVACY_ACCESS_API,
                severity="high",
                check_function=self._check_privacy_access_api,
            )
        )

        # 容器访问限制规则
        self.rules.append(
            iOS16Rule(
                rule_id="IOS16-CONTAINER-001",
                name="不安全的容器访问",
                description="应用可能尝试访问iOS 16+限制的容器路径",
                feature_type=iOS16FeatureType.CONTAINER_ACCESS,
                severity="medium",
                check_function=self._check_container_access,
            )
        )

        # 剪贴板访问通知规则
        self.rules.append(
            iOS16Rule(
                rule_id="IOS16-PASTEBOARD-001",
                name="频繁剪贴板访问",
                description="应用频繁访问剪贴板内容，可能会触发用户通知",
                feature_type=iOS16FeatureType.PASTEBOARD_ACCESS,
                severity="medium",
                check_function=self._check_pasteboard_access,
            )
        )

        # 照片库有限访问规则
        self.rules.append(
            iOS16Rule(
                rule_id="IOS16-PHOTOS-001",
                name="照片库访问级别配置",
                description="应用应配置照片库访问级别，支持有限访问模式",
                feature_type=iOS16FeatureType.PHOTOS_LIMITED_LIBRARY,
                severity="medium",
                check_function=self._check_photos_access,
            )
        )

        # 隐私报告规则
        self.rules.append(
            iOS16Rule(
                rule_id="IOS16-PRIVACY-REPORT-001",
                name="隐私报告兼容性",
                description="应用应确保API使用与隐私报告兼容",
                feature_type=iOS16FeatureType.APP_PRIVACY_REPORT,
                severity="medium",
                check_function=self._check_privacy_report_compatibility,
            )
        )

        # 屏幕捕获API规则
        self.rules.append(
            iOS16Rule(
                rule_id="IOS16-SCREEN-CAPTURE-001",
                name="屏幕捕获API使用",
                description="应用使用屏幕捕获API，应确保安全使用",
                feature_type=iOS16FeatureType.SCREEN_CAPTURE_API,
                severity="high",
                check_function=self._check_screen_capture_api,
            )
        )

        # 实况文本API规则
        self.rules.append(
            iOS16Rule(
                rule_id="IOS16-LIVE-TEXT-001",
                name="实况文本API使用",
                description="应用使用实况文本API，应确保数据安全处理",
                feature_type=iOS16FeatureType.LIVE_TEXT_API,
                severity="low",
                check_function=self._check_live_text_api,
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

    def _check_privacy_access_api(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS16Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查隐私访问API声明

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not info_plist:
            return None

        # iOS 16+隐私访问API类别
        privacy_categories = [
            "NSPrivacyAccessedAPICategoryUserDefaults",
            "NSPrivacyAccessedAPICategoryFileTimestamp",
            "NSPrivacyAccessedAPICategorySystemBootTime",
            "NSPrivacyAccessedAPICategoryDiskSpace",
            "NSPrivacyAccessedAPICategoryFileProviderPresence",
            "NSPrivacyAccessedAPICategoryVolumeInformation",
        ]

        # 检查是否缺少隐私访问API声明
        missing_categories = []
        for category in privacy_categories:
            if category not in info_plist:
                missing_categories.append(category)

        if missing_categories:
            return {
                "description": "应用可能缺少iOS 16+所需的隐私访问API类别声明",
                "impact": "用户可能会收到未声明API使用的警告，影响用户体验和信任",
                "recommendation": "在Info.plist中添加所需的隐私访问API类别声明，每个类别使用简短明确的描述",
                "evidence": {"missing_categories": missing_categories, "file": "Info.plist"},
            }

        return None

    def _check_container_access(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS16Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查容器访问限制

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        # iOS 16+容器化访问限制路径
        restricted_paths = [
            "/private/var/mobile/Containers/Data/Application/",
            "/private/var/mobile/Containers/Bundle/Application/",
            "/private/var/mobile/Containers/Shared/AppGroup/",
            "/private/var/mobile/Library/Caches/com.apple.containermanagerd/",
            "/private/var/mobile/Containers/Shared/SystemGroup/",
        ]

        # 在二进制文件中搜索受限路径
        if app_bundle_path:
            app_name = os.path.basename(app_bundle_path).replace(".app", "")
            binary_path = os.path.join(app_bundle_path, app_name)

            if os.path.exists(binary_path) and os.path.isfile(binary_path):
                try:
                    from src.utils.binary_strings import extract_strings_from_file

                    content = "\n".join(extract_strings_from_file(binary_path))

                    # 查找受限路径
                    found_paths = []
                    for path in restricted_paths:
                        if path in content:
                            found_paths.append(path)

                    if found_paths:
                        return {
                            "description": "应用可能尝试访问iOS 16+限制的容器路径",
                            "impact": "在iOS 16+上，直接访问这些路径可能会导致应用崩溃或行为异常",
                            "recommendation": "使用适当的API访问应用数据，如FileManager.default.urls(for:in:)和containerURL(forSecurityApplicationGroupIdentifier:)",
                            "evidence": {
                                "found_paths": found_paths,
                                "file": os.path.basename(binary_path),
                            },
                        }

                except Exception as e:
                    logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_pasteboard_access(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS16Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查剪贴板访问通知

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        # 在二进制文件中搜索剪贴板访问API
        if app_bundle_path:
            app_name = os.path.basename(app_bundle_path).replace(".app", "")
            binary_path = os.path.join(app_bundle_path, app_name)

            if os.path.exists(binary_path) and os.path.isfile(binary_path):
                try:
                    from src.utils.binary_strings import extract_strings_from_file

                    content = "\n".join(extract_strings_from_file(binary_path))

                    # 剪贴板访问API
                    pasteboard_apis = [
                        "UIPasteboard.general",
                        "UIPasteboard.general.string",
                        "UIPasteboard.general.URL",
                        "UIPasteboard.general.image",
                        "UIPasteboard.general.items",
                        "UIPasteboard.general.setItems",
                    ]

                    # 查找剪贴板访问API
                    found_apis = []
                    for api in pasteboard_apis:
                        if api in content:
                            found_apis.append(api)

                    if found_apis:
                        return {
                            "description": "应用访问系统剪贴板，在iOS 16+上将触发用户通知",
                            "impact": "频繁剪贴板访问会向用户显示通知，可能影响用户体验和信任",
                            "recommendation": "减少剪贴板访问，只在必要时访问，并考虑使用应用内私有剪贴板",
                            "evidence": {
                                "found_apis": found_apis,
                                "file": os.path.basename(binary_path),
                            },
                        }

                except Exception as e:
                    logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_photos_access(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS16Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查照片库访问级别配置

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        if not info_plist:
            return None

        # 检查照片库访问权限
        if "NSPhotoLibraryUsageDescription" in info_plist:
            # 检查是否配置了访问级别
            if "PHPhotoLibraryPreventAutomaticLimitedAccessAlert" not in info_plist:
                return {
                    "description": "应用请求照片库访问权限，但未配置有限访问模式的处理",
                    "impact": "在用户选择有限访问模式时，应用可能不会正确处理，影响用户体验",
                    "recommendation": "添加PHPhotoLibraryPreventAutomaticLimitedAccessAlert键，根据应用需求设置为true或false",
                    "evidence": {
                        "key": "NSPhotoLibraryUsageDescription",
                        "value": info_plist["NSPhotoLibraryUsageDescription"],
                        "file": "Info.plist",
                    },
                }

            # 在二进制文件中搜索照片库API
            if app_bundle_path:
                app_name = os.path.basename(app_bundle_path).replace(".app", "")
                binary_path = os.path.join(app_bundle_path, app_name)

                if os.path.exists(binary_path) and os.path.isfile(binary_path):
                    try:
                        from src.utils.binary_strings import extract_strings_from_file

                        content = "\n".join(extract_strings_from_file(binary_path))

                        # 检查是否使用了限制库访问级别的API
                        limited_access_apis = [
                            "PHAccessLevelReadWrite",
                            "PHAuthorizationStatusLimited",
                            "requestAuthorizationForAccessLevel",
                        ]

                        found_apis = False
                        for api in limited_access_apis:
                            if api in content:
                                found_apis = True
                                break

                        if not found_apis:
                            return {
                                "description": "应用可能未适配照片库有限访问模式",
                                "impact": "在用户选择有限访问模式时，应用可能不会正确处理，影响用户体验",
                                "recommendation": "使用PHPhotoLibrary.requestAuthorization(for:handler:)来请求适当的访问级别，并处理有限访问状态",
                                "evidence": {
                                    "missing_apis": limited_access_apis,
                                    "file": os.path.basename(binary_path),
                                },
                            }

                    except Exception as e:
                        logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_privacy_report_compatibility(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS16Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查隐私报告兼容性

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        # 在二进制文件中搜索可能被隐私报告标记的API
        if app_bundle_path:
            app_name = os.path.basename(app_bundle_path).replace(".app", "")
            binary_path = os.path.join(app_bundle_path, app_name)

            if os.path.exists(binary_path) and os.path.isfile(binary_path):
                try:
                    from src.utils.binary_strings import extract_strings_from_file

                    content = "\n".join(extract_strings_from_file(binary_path))

                    # 可能被隐私报告标记的API
                    privacy_apis = [
                        "UIDevice.current.identifierForVendor",
                        "ASIdentifierManager.shared",
                        "CTTelephonyNetworkInfo",
                        "CLLocationManager",
                        "AVCaptureDevice.authorizationStatus",
                        "CNContactStore.authorizationStatus",
                        "CMMotionActivityManager",
                    ]

                    # 查找可能被隐私报告标记的API
                    found_apis = []
                    for api in privacy_apis:
                        if api in content:
                            found_apis.append(api)

                    if found_apis:
                        return {
                            "description": "应用使用的API可能会在隐私报告中显示",
                            "impact": "用户可能会在隐私报告中看到应用的数据访问活动，可能影响用户信任",
                            "recommendation": "确保只在必要时访问敏感数据，并在隐私政策中明确说明数据使用方式",
                            "evidence": {
                                "found_apis": found_apis,
                                "file": os.path.basename(binary_path),
                            },
                        }

                except Exception as e:
                    logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_screen_capture_api(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS16Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查屏幕捕获API使用

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        # 在二进制文件中搜索屏幕捕获API
        if app_bundle_path:
            app_name = os.path.basename(app_bundle_path).replace(".app", "")
            binary_path = os.path.join(app_bundle_path, app_name)

            if os.path.exists(binary_path) and os.path.isfile(binary_path):
                try:
                    from src.utils.binary_strings import extract_strings_from_file

                    content = "\n".join(extract_strings_from_file(binary_path))

                    # 屏幕捕获API
                    screen_capture_apis = [
                        "RPScreenRecorder",
                        "startCaptureWithHandler",
                        "startRecordingWithHandler",
                        "SCShareableContent",
                        "SCScreenCaptureSession",
                        "SCContentSharingSession",
                    ]

                    # 查找屏幕捕获API
                    found_apis = []
                    for api in screen_capture_apis:
                        if api in content:
                            found_apis.append(api)

                    if found_apis:
                        return {
                            "description": "应用使用屏幕捕获API，可能访问敏感信息",
                            "impact": "应用可能捕获包含敏感信息的屏幕内容，存在隐私风险",
                            "recommendation": "确保只在必要时使用屏幕捕获，并在隐私政策中明确说明。实施过滤机制以避免捕获敏感信息。",
                            "evidence": {
                                "found_apis": found_apis,
                                "file": os.path.basename(binary_path),
                            },
                        }

                except Exception as e:
                    logger.warning(f"检查二进制文件时出错: {e}")

        return None

    def _check_live_text_api(
        self,
        app_bundle_path: str,
        sandbox_path: str,
        info_plist: Optional[Dict[str, Any]],
        rule: iOS16Rule,
    ) -> Optional[Dict[str, Any]]:
        """
        检查实况文本API使用

        参数:
            app_bundle_path: 应用包路径
            sandbox_path: 沙盒路径
            info_plist: Info.plist内容
            rule: 规则对象

        返回:
            发现的问题或None
        """
        # 在二进制文件中搜索实况文本API
        if app_bundle_path:
            app_name = os.path.basename(app_bundle_path).replace(".app", "")
            binary_path = os.path.join(app_bundle_path, app_name)

            if os.path.exists(binary_path) and os.path.isfile(binary_path):
                try:
                    from src.utils.binary_strings import extract_strings_from_file

                    content = "\n".join(extract_strings_from_file(binary_path))

                    # 实况文本API
                    live_text_apis = [
                        "DataScannerViewController",
                        "VNDocumentCameraViewController",
                        "recognizedDataTypes",
                        "VisionKit.DataScannerViewController",
                        "ImageAnalysisInteraction",
                    ]

                    # 查找实况文本API
                    found_apis = []
                    for api in live_text_apis:
                        if api in content:
                            found_apis.append(api)

                    if found_apis:
                        return {
                            "description": "应用使用实况文本API，处理用户图像中的文本",
                            "impact": "应用可能处理用户图像中的敏感文本数据，如信用卡号、地址等",
                            "recommendation": "确保安全处理从实况文本API获取的数据，避免未经用户同意的网络传输",
                            "evidence": {
                                "found_apis": found_apis,
                                "file": os.path.basename(binary_path),
                            },
                        }

                except Exception as e:
                    logger.warning(f"检查二进制文件时出错: {e}")

        return None


# 简单的测试示例
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="iOS 16+ 沙盒安全规则检查")
    parser.add_argument("app_bundle_path", help="应用包路径")
    parser.add_argument("sandbox_path", help="沙盒路径")
    parser.add_argument("--output", help="输出文件路径")

    args = parser.parse_args()

    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    # 创建规则引擎
    engine = iOS16RuleEngine()

    # 运行检查
    findings = engine.run_checks(args.app_bundle_path, args.sandbox_path)

    # 输出结果
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(findings, f, indent=2)
        print(f"检查结果已保存到: {args.output}")
    else:
        print(json.dumps(findings, indent=2))
