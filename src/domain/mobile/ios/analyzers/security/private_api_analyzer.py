#!/usr/bin/env python3
"""
私有API使用分析器

检测iOS应用中的私有API使用情况，包括直接调用和间接调用。

作者: Claude
日期: 2025年4月20日
版本: 0.1.0
"""

import json
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Optional


# 配置日志
logger = logging.getLogger(__name__)


class PrivateAPIAnalyzer:
    """私有API使用分析器类"""

    def __init__(self, private_api_database_path: Optional[Any] = None) -> None:
        """
        初始化分析器

        参数:
            private_api_database_path (str, optional): 私有API数据库路径，默认为内置数据库
        """
        # 加载私有API数据库
        self.private_apis = self._load_private_api_database(private_api_database_path)

        # 常见私有框架前缀
        self.private_framework_prefixes = [
            "UI",  # _UIScreen, _UIViewServiceSession 等
            "NS",  # _NSZombie, _NSDispatchData 等
            "OS_",  # OS_dispatch, OS_xpc 等
            "_",  # _IOSurfaceLock, _XCT 等
            "XPC",  # XPC_ACTIVITY 等
            "BS",  # BSXPCCoder, BSAuditToken 等
            "LS",  # LSApplicationWorkspace 等
            "SB",  # SBApplicationController 等
            "CK",  # CKDatabaseOperation 等
            "Mutability",  # MutabilityTransitiveClosureNode 等
        ]

        # 常见私有框架路径
        self.private_frameworks = [
            "/System/Library/PrivateFrameworks/",
            "/System/Library/Frameworks/IOKit.framework/",
            "/System/Library/Frameworks/Security.framework/PrivateHeaders/",
        ]

        # 已知危险的私有API
        self.dangerous_private_apis = [
            "UIDebuggingInformationOverlay",
            "_XCT_testBundleWasLoadedNotification",
            "_UIGetImageNameForUTI",
            "SecTaskCopyValueForEntitlement",
            "SecTaskCreateFromSelf",
            "task_for_pid",
            "mach_task_self",
            "proc_task_for_pid",
            "dlsym",
            "dlopen",
            "method_exchangeImplementations",
            "class_replaceMethod",
            "objc_setAssociatedObject",
            "IOServiceMatching",
            "IORegistryEntryCreateCFProperties",
            "IOServiceGetMatchingServices",
            "syscall",
        ]

    def _load_private_api_database(self, database_path: Optional[Any] = None) -> Any:
        """
        加载私有API数据库

        参数:
            database_path (str, optional): 数据库路径

        返回:
            dict: 私有API信息
        """
        if database_path and os.path.exists(database_path):
            try:
                with open(database_path, encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"加载私有API数据库失败: {e}")

        # 如果未提供数据库路径或加载失败，使用内置简化数据库
        # 这个简化版本包含常见的私有API类别和一些示例
        return {
            "classes": [
                "_UIScreenEdgePanRecognizer",
                "_UIViewServiceSession",
                "_UINavigationInteractiveTransition",
                "_UISheetPresentationController",
                "_UIRemoteView",
                "_UIBackdropView",
                "_UITableViewCellSeparatorView",
                "_NSZombie",
                "_NSConcreteTask",
                "_NSDispatchData",
                "SBApplicationController",
                "LSApplicationWorkspace",
                "BSAuditToken",
                "XPCActivity",
                "UIDebuggingInformationOverlay",
                "MutabilityTransitiveClosureNode",
            ],
            "methods": [
                "_performSecureOperationWithURL:",
                "_accessibilityHitTest:",
                "_accessibilityUserTestingAttributes",
                "_accessibilityUserTestingChildren",
                "_addBoundsAnimation",
                "_allowsEarlyEndOfScrollDeceleration",
                "_allowsEffectivelyFullscreen",
                "_backgroundColorIgnoringEffects",
                "_captureSync",
                "_collectKeyboardLayoutGuides",
                "_completeAndRunAsynchronousTask:withProperties:completionHandler:",
                "_conditionallyUpdateScrollViewAnimations",
                "_currentOverlayTheme",
                "_currentViewScale",
                "_destructiveActionWasPerformed",
                "_deviceOrientation",
                "_dialogController",
                "_didReceiveMemoryWarning",
                "_displayLink",
                "_displayLinkDidFire",
                "_disableSystemGestureWhenScrollingBannerEnabled",
                "_documentOverlayView",
                "_dragController",
                "_drawsAsBackdropOverlayWithBlendMode:",
                "_effectiveActivityItemsConfiguration",
                "_effectivePresentationController",
                "_endpointForActivity:outError:",
                "_errorChangedFromError:toError:",
                "_finishObservingOtherScrollView:",
                "_finishedSettingContentOffsetToCorrectAnimationCurve:",
                "_finishInitializingScrollViewFlags",
                "_firstResponder",
                "_focusSystem",
                "_fullRange",
                "_fullText",
                "_getAccessibilityNodeForView:request:reply:",
                "_getClickableContentTypes",
                "_getHitTestableContentTypes:",
                "_getInteractionTintColor",
                "_getWindow",
                "_internalConstraints",
                "_isBannerEnabled",
                "_isFullscreenLayout",
                "_isLayout",
                "_isNavigationGestureRecognizerContainmentEnabled",
                "_keyCommandForKeyboardShortcut:context:",
                "_killAllChildExecutions",
                "_layer",
                "_layoutSubviewsWarningCheck",
                "_linkSessionToParent:",
                "_liveAppearance",
                "_loginUISecondaryDisplay",
                "_moreContentOpacity",
                "_motionEffectsEnabled",
                "_navigateFocusInDirection:selectionMode:modifiers:originalEvent:",
                "_navigationBar",
                "_navigationItemBarButton",
                "_nestedApplyCommand:to:mapping:view:collapsePairsWithNoChange:",
                "_newRemoteViewControllerForBundleID:forceNewProcess:interface:service:error:",
                "_nextResponder",
                "_numberOfTaps",
                "_obscureMetadataForKeys:",
                "_observeScrollViewDidScroll:lastOffset:",
                "_openURL:",
                "_originalPresentationController",
                "_overridesSafeAreaInsets",
                "_overrideUserInterfaceStyle",
                "_overrideUserInterfaceRenderingMode",
                "_overrideVibrancyTrait:",
                "_parentModalViewController",
                "_parentSearchBarController",
                "_parentTraitEnvironment",
                "_pauseLocationUpdatesAutomatically",
                "_paused",
                "_peripheralBarButtonItem",
                "_permanentDocumentURL",
                "_playCallbackIfNecessary",
                "_preferredModalPresentationStyle",
                "_preferredStatusBarStyleAnimationParameters",
                "_presentAnimated:presentationManager:fromModelObject:completion:",
                "_presenter",
                "_presentingViewControllerDidChangeToVisible:",
                "_presentationContextViewController",
                "_previousResponder",
                "_previousTraitCollection",
                "_privateSession",
                "_processDidExit",
                "_provideContextualPreviewsForURL:inView:atPoint:originProvider:handledCount:",
                "_queuedAnimationAttributes",
                "_rate",
                "_reallyWantsFullScreenLayout",
                "_reallyWantsCrossfade",
                "_registerForObservedScrollViewWillBeginDragging",
                "_registerForObservedScrollViewDidEndDragging",
                "_registerForKeyboardNotifications",
                "_registerForKVONotificationsWithObserver:ofObject:forKeyPath:context:",
                "_registerForControllerCallbacks",
                "_registerForMemoryWarningNotifications",
                "_releaseAllVideos",
                "_removeAllAnimations",
                "_removeKeyboardDismissGesture",
                "_reportAmbiguityInLayoutForView:subviewIndex:withAmbiguity:isAmbiguous:",
                "_requestAnimationAfterDelay:",
                "_requiresCustomPresentationController",
                "_resetForReuse",
                "_resetLayoutEnginePositionAndSizeToMatchView",
                "_resolvedConfiguration",
                "_respectDisableFocusScopeCorrection",
                "_restoreSnapshot:",
                "_resumeLiveAppearance",
                "_safariViewControllerDismissedWithViewControllerStillActive:",
                "_safeAreaInsetsDidChangeForView:",
                "_saveSessionValue:forKey:",
                "_scanForRegisteredViewControllersInViewController:",
                "_scrollingExtent",
                "_scroller",
                "_scrollViewWillEndDraggingWithVelocity:targetContentOffset:",
                "_searchDidReceiveFocus",
                "_setAllowsExcessiveLayoutWarnings:",
                "_setCancelButtonTextColor:",
                "_setCountOfAnimatableLayerSubLayers:",
                "_setDraggingEnabled:",
                "_setExclusiveTouch:",
                "_setFirstResponder:",
                "_setInfoAttributes:animation:anchor:",
                "_setInteraction:allowedInCurrentState:",
                "_setInteractionTintColor:",
                "_setInterfaceOrientation:",
                "_setKeepsRasterizationOnActiveTransition:",
                "_setLiveAppearance:",
                "_setLegacyBarButtonItemPreferredForwardActions:",
                "_setLoginUISession:",
                "_setMaskView:",
                "_setMaximumLayoutWidth:thatFits:",
                "_setMediaPlaybackAllowed:",
                "_setMoreContentOpacity:",
                "_setMotionEffectsEnabled:",
                "_setOverrideUserInterfaceStyle:",
                "_setParallax:forAxis:",
                "_setPreferredMaxLayoutWidth:",
                "_setPreviewingDelegate:previewingGestureRecognizerForFailure:delegate:",
                "_setPresentationController:animated:",
                "_setScrollViewObservedReferenceFrameView:",
                "_setSecondResponder:",
                "_setSpecialGestureRecognizer:",
                "_setShouldLoadPreviewsOnTapAndHold:",
                "_setShouldInstallRootViewControllerLayoutGuideConstraints:",
                "_setShowingLoadingView:",
                "_setTransform3D:",
                "_setUsesAsynchronousProtocol:",
                "_setViewFlags:",
                "_setVisible:notify:",
                "_shadowView",
                "_shouldAdaptToMoveWithTransition:",
                "_shouldAlwaysSetWindowSceneAppearanceActive",
                "_shouldAnimatePropertyWithKey:",
                "_shouldAppearOnLeaf:",
                "_shouldAppearForContextMenu:",
                "_shouldForwardMovementToFocusEngine:withEvent:searchAnchors:",
                "_shouldForwardSystemGestureToChildScrollView:",
                "_shouldObserveScrollViewDidScroll",
                "_shouldOptOutOfHTML5VideoPlayback",
                "_shouldRespectSystemMinimumLayoutMargins",
                "_shouldUpdateFocusInContext:",
                "_showAccessibilityCalloutBar",
                "_showController:sender:",
                "_showFooter",
                "_showLoadingIndicator",
                "_showServiceViewControllerWithURL:title:useSpringBoard:presentModally:animated:sender:setupControllerHandler:documentController:",
                "_showViewController:",
                "_show:withTransition:",
                "_showNetworkActivityIndicator",
                "_skippedUpdateScrollViewsAfterDelay",
                "_smoothScrollToPosition:speed:animated:",
                "_socialIconViewForSocialService",
                "_sourceViewForActivityItem:ofType:withDefault:",
                "_statusBarFlags",
                "_stateRestorationDidFinish",
                "_statusBarHomeLockIconState",
                "_statusBarOrientationHoldEnabled",
                "_statusBarWindow",
                "_statusVisibility",
                "_stateRestorationIdentifier",
                "_startObservingOtherScrollView:",
                "_startNetServiceBrowser:didRemoveService:moreComing:",
                "_stopScrollingDeceleration",
                "_supportedInterfaceOrientations",
                "_supportedOrientations",
                "_toolbarOpacity",
                "_trackpadScrollDidBeginInView:",
                "_transitionToTextServicesWithHandler:",
                "_treatKeyboardAsFinal",
                "_tvExtrasDidMoveToWindow",
                "_updateChargeView",
                "_updateLayoutEngineIfNeeded",
                "_updateLegibility",
                "_updateLegibilityView",
                "_updateVisibleFont",
                "_userActivity",
                "_usesAsynchronousProtocol",
                "_usesCustomPresentationController",
                "_valueForRemoteMethod:arguments:",
                "_verticalInset:",
                "_viewAnimationsDidStop",
                "_viewControllers",
                "_viewControllerToPresentFrom",
                "_viewDidDrawCount",
                "_viewData",
                "_viewDelegate",
                "_viewWillBeRemovedFromWindow",
                "_visibilityTestsHidden",
                "_visibleInteractionTintColor",
                "_vo_isExplicitlyHidden",
                "_webViewWantsFullScreenDisplay:forVideoElement:",
                "_webViewWantsDismissAction:",
                "_webviewDidCommitNavigation:",
                "_webviewWebContentProcessDidTerminate:",
                "_willBeImplicitStatusBar",
                "_willMoveToWindow:",
                "_willResignActive",
                "_windowBecameKey:",
                "_windowResignedKey:",
                "_windowResignedKey",
                "_wouldConsumeHitTest:",
                "_wrapperDelegate",
                "_wrapperView",
                "_writeToPreferencesWithKey:domain:data:",
                "_writingDirection",
                "_wrapsText",
                "_XCT_testBundleWasLoadedNotification",
                "_UIGetImageNameForUTI",
                "SecTaskCopyValueForEntitlement",
                "SecTaskCreateFromSelf",
                "task_for_pid",
                "mach_task_self",
                "proc_task_for_pid",
                "method_exchangeImplementations",
                "class_replaceMethod",
                "objc_setAssociatedObject",
                "IOServiceMatching",
                "IORegistryEntryCreateCFProperties",
                "IOServiceGetMatchingServices",
                "syscall",
            ],
            "categories": {
                "system_integrity": [
                    "method_exchangeImplementations",
                    "class_replaceMethod",
                    "objc_setAssociatedObject",
                    "task_for_pid",
                    "mach_task_self",
                    "proc_task_for_pid",
                    "syscall",
                ],
                "ui_manipulation": [
                    "UIDebuggingInformationOverlay",
                    "_UIGetImageNameForUTI",
                    "_UIScreenEdgePanRecognizer",
                    "_UISheetPresentationController",
                    "_UIRemoteView",
                    "_UIBackdropView",
                ],
                "app_info_access": [
                    "LSApplicationWorkspace",
                    "SBApplicationController",
                    "SecTaskCopyValueForEntitlement",
                    "SecTaskCreateFromSelf",
                ],
                "testing_frameworks": ["_XCT_testBundleWasLoadedNotification"],
                "hardware_access": [
                    "IOServiceMatching",
                    "IORegistryEntryCreateCFProperties",
                    "IOServiceGetMatchingServices",
                ],
            },
        }

    def analyze(
        self, binary_data: Any, disassembly: Optional[Any] = None, headers: Optional[Any] = None
    ) -> Any:
        """
        分析应用中的私有API使用情况

        参数:
            binary_data (dict): 二进制分析数据
            disassembly (str, optional): 反汇编数据
            headers (dict, optional): 类头文件数据

        返回:
            dict: 私有API分析结果
        """
        results = {
            "has_private_api_usage": False,
            "private_api_count": 0,
            "private_apis_detected": [],
            "dangerous_apis_detected": [],
            "private_frameworks_linked": [],
            "risk_assessment": {
                "risk_level": "low",  # low, medium, high, critical
                "rejection_risk": "low",  # App Store拒绝风险
                "security_impact": "low",  # 安全影响
                "stability_impact": "low",  # 稳定性影响
            },
            "recommendations": [],
        }

        # 提取字符串数据
        strings = binary_data.get("strings", "")

        # 提取符号数据
        symbols = []
        if "symbols" in binary_data and "symbols" in binary_data["symbols"]:
            symbols_data = binary_data["symbols"]["symbols"]
            if "external" in symbols_data:
                symbols.extend(symbols_data["external"])
            if "local" in symbols_data:
                symbols.extend(symbols_data["local"])

        # 提取链接的框架
        linked_frameworks = binary_data.get("linked_frameworks", [])

        # 检测直接私有API使用
        private_apis_detected = self._detect_direct_private_apis(strings, symbols)
        results["private_apis_detected"].extend(private_apis_detected)

        # 检测危险私有API
        dangerous_apis_detected = self._detect_dangerous_apis(private_apis_detected)
        results["dangerous_apis_detected"].extend(dangerous_apis_detected)

        # 检测私有框架链接
        private_frameworks_linked = self._detect_private_frameworks(linked_frameworks)
        results["private_frameworks_linked"].extend(private_frameworks_linked)

        # 如果有头文件数据，进行额外分析
        if headers:
            additional_apis = self._analyze_headers(headers)
            # 去重
            for api in additional_apis:
                if api not in results["private_apis_detected"]:
                    results["private_apis_detected"].append(api)

            # 检测新发现的危险API
            additional_dangerous = [
                api for api in additional_apis if api in self.dangerous_private_apis
            ]
            for api in additional_dangerous:
                if api not in results["dangerous_apis_detected"]:
                    results["dangerous_apis_detected"].append(api)

        # 如果有反汇编数据，进行额外分析
        if disassembly:
            indirect_apis = self._analyze_disassembly(disassembly)
            # 去重
            for api in indirect_apis:
                if api not in results["private_apis_detected"]:
                    results["private_apis_detected"].append(api)

            # 检测新发现的危险API
            indirect_dangerous = [
                api for api in indirect_apis if api in self.dangerous_private_apis
            ]
            for api in indirect_dangerous:
                if api not in results["dangerous_apis_detected"]:
                    results["dangerous_apis_detected"].append(api)

        # 更新计数
        results["private_api_count"] = len(results["private_apis_detected"])
        results["has_private_api_usage"] = results["private_api_count"] > 0

        # 评估风险
        self._assess_risk(results)

        # 生成建议
        self._generate_recommendations(results)

        return results

    def _detect_direct_private_apis(self, strings: Any, symbols: Any) -> Any:
        """
        检测直接私有API使用

        参数:
            strings (str): 二进制文件中的字符串
            symbols (list): 二进制文件中的符号

        返回:
            list: 检测到的私有API列表
        """
        detected_apis = []

        # 检查私有API类
        for private_class in self.private_apis.get("classes", []):
            if private_class in strings:
                api_entry = {
                    "api": private_class,
                    "type": "class",
                    "detection_method": "string_matching",
                    "category": self._categorize_api(private_class),
                }
                detected_apis.append(api_entry)

        # 检查私有API方法
        for private_method in self.private_apis.get("methods", []):
            # 检查是否以下划线开头的方法
            if private_method.startswith("_") and private_method in strings:
                api_entry = {
                    "api": private_method,
                    "type": "method",
                    "detection_method": "string_matching",
                    "category": self._categorize_api(private_method),
                }
                detected_apis.append(api_entry)

        # 检查符号表中的私有API
        for symbol in symbols:
            # 检查是否为私有API
            if symbol.startswith("_") and not symbol.startswith("__"):
                # 将符号分解为组件
                components = symbol.split("$")
                base_symbol = components[0]

                # 避免错误匹配
                if len(base_symbol) < 3:
                    continue

                # 检查是否是私有框架
                is_private_framework = False
                for prefix in self.private_framework_prefixes:
                    if base_symbol.startswith(prefix):
                        is_private_framework = True
                        break

                if is_private_framework:
                    api_entry = {
                        "api": base_symbol,
                        "type": "symbol",
                        "detection_method": "symbol_matching",
                        "category": self._categorize_api(base_symbol),
                    }
                    detected_apis.append(api_entry)

        # 去重
        unique_apis = []
        api_names = set()

        for api in detected_apis:
            api_name = api["api"]
            if api_name not in api_names:
                api_names.add(api_name)
                unique_apis.append(api)

        return unique_apis

    def _detect_dangerous_apis(self, detected_apis: Any) -> Any:
        """
        检测危险私有API

        参数:
            detected_apis (list): 检测到的私有API列表

        返回:
            list: 危险私有API列表
        """
        dangerous_apis = []

        for api_entry in detected_apis:
            api_name = api_entry["api"]
            if api_name in self.dangerous_private_apis:
                # 复制API条目，添加危险信息
                dangerous_entry = api_entry.copy()
                dangerous_entry["risk_level"] = self._get_api_risk_level(api_name)
                dangerous_entry["potential_impact"] = self._get_api_potential_impact(api_name)
                dangerous_apis.append(dangerous_entry)

        return dangerous_apis

    def _detect_private_frameworks(self, linked_frameworks: Any) -> Any:
        """
        检测私有框架链接

        参数:
            linked_frameworks (list): 链接的框架列表

        返回:
            list: 私有框架列表
        """
        private_frameworks = []

        for framework in linked_frameworks:
            for private_path in self.private_frameworks:
                if private_path in framework:
                    private_frameworks.append(
                        {"framework": framework, "is_private": True, "risk_level": "medium"}
                    )
                    break

        return private_frameworks

    def _analyze_headers(self, headers: Any) -> Any:
        """
        分析类头文件

        参数:
            headers (dict): 类头文件数据

        返回:
            list: 检测到的私有API列表
        """
        detected_apis = []

        for class_name, header_content in headers.items():
            # 查找类中的私有方法（以下划线开头）
            private_method_pattern = r"[-+]\s*\([^)]+\)\s*(_[a-zA-Z0-9_:]+)"
            matches = re.findall(private_method_pattern, header_content)

            for method_name in matches:
                # 检查方法是否在API数据库中
                if method_name in self.private_apis.get("methods", []):
                    api_entry = {
                        "api": method_name,
                        "type": "method",
                        "detection_method": "header_analysis",
                        "category": self._categorize_api(method_name),
                        "class": class_name,
                    }
                    detected_apis.append(api_entry)

        return detected_apis

    def _analyze_disassembly(self, disassembly: Any) -> Any:
        """
        分析反汇编代码

        参数:
            disassembly (str): 反汇编代码

        返回:
            list: 检测到的私有API列表
        """
        detected_apis = []

        # 查找objc_msgSend调用
        msgSend_pattern = r"bl\s+_objc_msgSend.*;\s*([a-zA-Z0-9_]+)"
        matches = re.findall(msgSend_pattern, disassembly)

        for potential_api in matches:
            # 检查方法是否在API数据库中
            if potential_api in self.private_apis.get("methods", []) or (
                potential_api.startswith("_") and len(potential_api) > 2
            ):
                api_entry = {
                    "api": potential_api,
                    "type": "method",
                    "detection_method": "disassembly_analysis",
                    "category": self._categorize_api(potential_api),
                }
                detected_apis.append(api_entry)

        # 查找直接函数调用
        function_call_pattern = r"bl\s+(_[a-zA-Z0-9_]+)"
        matches = re.findall(function_call_pattern, disassembly)

        for function_name in matches:
            # 检查函数是否在API数据库中
            if function_name in self.private_apis.get("methods", []):
                api_entry = {
                    "api": function_name,
                    "type": "function",
                    "detection_method": "disassembly_analysis",
                    "category": self._categorize_api(function_name),
                }
                detected_apis.append(api_entry)

        return detected_apis

    def _categorize_api(self, api_name: Any) -> str:
        """
        对API进行分类

        参数:
            api_name (str): API名称

        返回:
            str: API类别
        """
        # 查找API在预定义类别中的归属
        for category, apis in self.private_apis.get("categories", {}).items():
            if api_name in apis:
                return category

        # 根据API名称特征进行分类
        if api_name.startswith("_UI"):
            return "ui_manipulation"
        if api_name.startswith("_NS"):
            return "foundation"
        if "Task" in api_name or "Process" in api_name or "Entitlement" in api_name:
            return "system_integrity"
        if "Security" in api_name or "Secure" in api_name:
            return "security"
        if "File" in api_name or "Directory" in api_name:
            return "file_access"
        if "Network" in api_name or "URL" in api_name or "HTTP" in api_name:
            return "network"

        # 默认分类
        return "unknown"

    def _get_api_risk_level(self, api_name: Any) -> str:
        """
        获取API风险级别

        参数:
            api_name (str): API名称

        返回:
            str: 风险级别
        """
        # 高风险API
        high_risk_apis = [
            "task_for_pid",
            "mach_task_self",
            "proc_task_for_pid",
            "syscall",
            "method_exchangeImplementations",
            "class_replaceMethod",
            "objc_setAssociatedObject",
        ]

        # 中风险API
        medium_risk_apis = [
            "UIDebuggingInformationOverlay",
            "SecTaskCopyValueForEntitlement",
            "SecTaskCreateFromSelf",
            "IOServiceMatching",
            "IORegistryEntryCreateCFProperties",
            "IOServiceGetMatchingServices",
            "dlsym",
            "dlopen",
        ]

        if api_name in high_risk_apis:
            return "high"
        if api_name in medium_risk_apis:
            return "medium"
        return "low"

    def _get_api_potential_impact(self, api_name: Any) -> Any:
        """
        获取API潜在影响

        参数:
            api_name (str): API名称

        返回:
            str: 潜在影响描述
        """
        impact_descriptions = {
            "task_for_pid": "可能绕过沙箱限制，访问其他进程",
            "mach_task_self": "可能获取进程权限，危及系统安全",
            "proc_task_for_pid": "可能绕过权限检查，访问受限进程",
            "syscall": "可能执行底层系统调用，绕过安全限制",
            "method_exchangeImplementations": "可能修改系统方法实现，攻击运行时",
            "class_replaceMethod": "可能替换类方法，篡改系统行为",
            "objc_setAssociatedObject": "可能修改对象结构，影响系统稳定性",
            "UIDebuggingInformationOverlay": "可能暴露系统调试信息",
            "SecTaskCopyValueForEntitlement": "可能访问受限授权信息",
            "SecTaskCreateFromSelf": "可能修改应用授权信息",
            "IOServiceMatching": "可能绕过沙箱访问硬件信息",
            "IORegistryEntryCreateCFProperties": "可能读取设备敏感信息",
            "IOServiceGetMatchingServices": "可能枚举系统服务，获取设备信息",
            "dlsym": "可能动态加载受限函数，绕过安全检查",
            "dlopen": "可能动态加载私有框架，绕过链接检查",
        }

        return impact_descriptions.get(api_name, "可能使用未记录的API，导致应用不稳定或被拒")

    def _assess_risk(self, results: Any) -> None:
        """
        评估私有API使用风险

        参数:
            results (dict): 分析结果

        返回:
            None
        """
        # 计算风险评分
        risk_score = 0

        # 私有API数量贡献
        api_count = results["private_api_count"]
        if api_count > 0:
            risk_score += min(30, api_count * 5)  # 每个API 5分，最高30分

        # 危险API贡献
        for dangerous_api in results["dangerous_apis_detected"]:
            if dangerous_api.get("risk_level") == "high":
                risk_score += 25  # 高风险API 25分
            elif dangerous_api.get("risk_level") == "medium":
                risk_score += 15  # 中风险API 15分
            else:
                risk_score += 5  # 低风险API 5分

        # 私有框架贡献
        risk_score += len(results["private_frameworks_linked"]) * 10  # 每个私有框架 10分

        # 根据风险评分设置风险级别
        if risk_score >= 70:
            results["risk_assessment"]["risk_level"] = "critical"
        elif risk_score >= 40:
            results["risk_assessment"]["risk_level"] = "high"
        elif risk_score >= 20:
            results["risk_assessment"]["risk_level"] = "medium"
        else:
            results["risk_assessment"]["risk_level"] = "low"

        # 评估App Store拒绝风险
        if api_count > 0:
            if any(
                api.get("risk_level", "") == "high" for api in results["dangerous_apis_detected"]
            ):
                results["risk_assessment"]["rejection_risk"] = "high"
            elif len(results["private_frameworks_linked"]) > 0 or api_count > 5:
                results["risk_assessment"]["rejection_risk"] = "medium"
            else:
                results["risk_assessment"]["rejection_risk"] = "low"

        # 评估安全影响
        if any(api.get("risk_level", "") == "high" for api in results["dangerous_apis_detected"]):
            results["risk_assessment"]["security_impact"] = "high"
        elif any(
            api.get("risk_level", "") == "medium" for api in results["dangerous_apis_detected"]
        ):
            results["risk_assessment"]["security_impact"] = "medium"
        elif api_count > 0:
            results["risk_assessment"]["security_impact"] = "low"

        # 评估稳定性影响
        if api_count > 10:
            results["risk_assessment"]["stability_impact"] = "high"
        elif api_count > 5:
            results["risk_assessment"]["stability_impact"] = "medium"
        elif api_count > 0:
            results["risk_assessment"]["stability_impact"] = "low"

    def _generate_recommendations(self, results: Any) -> None:
        """
        生成安全建议

        参数:
            results (dict): 分析结果

        返回:
            None
        """
        recommendations = []

        # 如果检测到私有API使用
        if results["has_private_api_usage"]:
            recommendations.append("移除所有私有API的使用，使用公共API替代")

            # 添加特定危险API的建议
            for api in results["dangerous_apis_detected"]:
                api_name = api["api"]
                category = api.get("category", "unknown")

                if category == "system_integrity":
                    recommendations.append(f"停止使用 {api_name}，这可能绕过系统安全机制")
                elif category == "ui_manipulation":
                    recommendations.append(f"停止使用 {api_name}，使用公共UI API")
                elif category == "app_info_access":
                    recommendations.append(f"停止使用 {api_name}，使用应用扩展API或请求适当的权限")
                elif category == "hardware_access":
                    recommendations.append(f"停止使用 {api_name}，使用公共硬件访问API")
                else:
                    recommendations.append(f"停止使用 {api_name}，找到公共API替代方案")

            # 添加私有框架建议
            if results["private_frameworks_linked"]:
                recommendations.append("停止链接私有框架，使用公共框架")

            # 添加App Store合规性建议
            if results["risk_assessment"]["rejection_risk"] != "low":
                recommendations.append(
                    "警告：应用可能因使用私有API而被App Store拒绝，确保移除所有私有API使用"
                )

        # 添加一般性建议
        recommendations.append("定期检查代码，确保不使用私有API和框架")
        recommendations.append("使用开发者文档中记录的公共API")
        recommendations.append("考虑使用静态分析工具在构建过程中检测私有API使用")

        # 更新结果
        results["recommendations"] = recommendations
