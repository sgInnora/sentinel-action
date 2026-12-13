#!/usr/bin/env python3
"""
后台处理安全性分析器

分析iOS应用的后台处理安全性，包括后台模式配置、数据处理和保护措施。

作者: Claude
日期: 2025年4月20日
版本: 0.1.0
"""

import json
import logging
import os
import re
from pathlib import Path
from typing import Any


# 配置日志
logger = logging.getLogger(__name__)


class BackgroundSecurityAnalyzer:
    """后台处理安全性分析器类"""

    def __init__(self) -> None:
        """初始化分析器"""
        # 后台执行模式
        self.background_modes = [
            "audio",
            "location",
            "voip",
            "newsstand-content",
            "external-accessory",
            "bluetooth-central",
            "bluetooth-peripheral",
            "fetch",
            "remote-notification",
            "processing",
            "push-to-talk",
        ]

        # 具有安全风险的后台模式
        self.risky_background_modes = [
            "location",
            "voip",
            "external-accessory",
            "bluetooth-central",
            "bluetooth-peripheral",
            "remote-notification",
            "processing",
        ]

        # 安全功能
        self.security_features = {
            "secure_termination": [
                "applicationWillTerminate:",
                "UIApplicationWillTerminateNotification",
            ],
            "secure_background_transition": [
                "applicationDidEnterBackground:",
                "UIApplicationDidEnterBackgroundNotification",
                "applicationWillEnterForeground:",
                "UIApplicationWillEnterForegroundNotification",
            ],
            "state_restoration": [
                "applicationWillResignActive:",
                "UIApplicationWillResignActiveNotification",
                "applicationDidBecomeActive:",
                "UIApplicationDidBecomeActiveNotification",
            ],
            "data_protection": [
                "NSFileProtectionComplete",
                "NSFileProtectionCompleteUnlessOpen",
                "NSFileProtectionCompleteUntilFirstUserAuthentication",
            ],
            "background_fetch": [
                "performFetchWithCompletionHandler:",
                "setMinimumBackgroundFetchInterval:",
            ],
            "background_processing": [
                "beginBackgroundTaskWithExpirationHandler:",
                "beginBackgroundTaskWithName:expirationHandler:",
                "endBackgroundTask:",
            ],
            "background_url_session": [
                "URLSessionConfiguration backgroundSessionConfigurationWithIdentifier:",
                "handleEventsForBackgroundURLSession:completionHandler:",
                "URLSession:downloadTask:didFinishDownloadingToURL:",
            ],
        }

        # 不安全的后台处理实践
        self.insecure_practices = {
            "insecure_data_handling": [
                "NSUserDefaults",
                "writeToFile:atomically:",
                "writeToURL:atomically:",
                "objectForKey:",
                "NSKeyedArchiver",
                "NSCoding",
            ],
            "insecure_url_session": [
                "URLSessionConfiguration defaultSessionConfiguration",
                "URLSessionConfiguration ephemeralSessionConfiguration",
                "NSURLIsExcludedFromBackupKey",
            ],
            "infinite_background_tasks": ["while\\s*\\(", "for\\s*\\(", "do\\s*{"],
            "insecure_location_handling": [
                "startUpdatingLocation",
                "startMonitoringSignificantLocationChanges",
                "startMonitoringForRegion:",
                "setAllowsBackgroundLocationUpdates:",
            ],
            "excessive_wake_up": [
                "registerForRemoteNotifications",
                "setKeepAliveTimeout:",
                "setMinimumBackgroundFetchInterval:NSURLSessionConfiguration",
            ],
        }

    def analyze(self, app_data: Any) -> Any:
        """
        分析应用的后台处理安全性

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 后台处理安全性分析结果
        """
        results = {
            "background_capabilities": {
                "modes": [],
                "risky_modes": [],
                "background_tasks": False,
                "background_fetch": False,
                "remote_notifications": False,
                "location_updates": False,
                "voip": False,
                "background_processing": False,
                "extended_background": False,
            },
            "security_features": {
                "implemented_features": [],
                "missing_features": [],
                "secure_termination": False,
                "secure_background_transition": False,
                "state_restoration": False,
                "data_protection": False,
                "secure_background_tasks": False,
            },
            "insecure_practices": {
                "detected_practices": [],
                "insecure_data_handling": False,
                "insecure_url_session": False,
                "infinite_background_tasks": False,
                "insecure_location_handling": False,
                "excessive_wake_up": False,
            },
            "risk_assessment": {
                "overall_risk": "low",  # low, medium, high
                "data_leakage_risk": "low",  # low, medium, high
                "resource_abuse_risk": "low",  # low, medium, high
                "user_privacy_risk": "low",  # low, medium, high
                "risk_score": 0,  # 0-100
            },
            "recommendations": [],
        }

        # 提取元数据
        metadata = app_data.get("metadata", {})

        # 提取二进制数据
        binary_data = app_data.get("binary", {})
        strings = binary_data.get("strings", "")

        # 提取源代码数据
        source_files = app_data.get("source_files", {})

        # 分析后台执行模式
        self._analyze_background_modes(metadata, results)

        # 分析安全功能实现
        self._analyze_security_features(strings, source_files, results)

        # 分析不安全实践
        self._analyze_insecure_practices(strings, source_files, results)

        # 分析后台任务使用
        self._analyze_background_tasks(strings, source_files, results)

        # 评估风险
        self._assess_risk(results)

        # 生成建议
        self._generate_recommendations(results)

        return results

    def _analyze_background_modes(self, metadata: Any, results: Any) -> None:
        """
        分析后台执行模式

        参数:
            metadata (dict): 元数据
            results (dict): 结果字典
        """
        # 从Info.plist提取后台模式
        background_modes = []

        if "UIBackgroundModes" in metadata.get("raw_data", {}):
            background_modes = metadata["raw_data"]["UIBackgroundModes"]
        elif "raw_data" in metadata and "UIBackgroundModes" in metadata["raw_data"]:
            background_modes = metadata["raw_data"]["UIBackgroundModes"]

        # 确保类型为列表
        if not isinstance(background_modes, list):
            background_modes = [background_modes]

        # 检查风险后台模式
        risky_modes = [mode for mode in background_modes if mode in self.risky_background_modes]

        # 更新结果
        results["background_capabilities"]["modes"] = background_modes
        results["background_capabilities"]["risky_modes"] = risky_modes

        # 检查特定后台功能
        results["background_capabilities"]["location_updates"] = "location" in background_modes
        results["background_capabilities"]["voip"] = "voip" in background_modes
        results["background_capabilities"]["background_fetch"] = "fetch" in background_modes
        results["background_capabilities"]["remote_notifications"] = (
            "remote-notification" in background_modes
        )
        results["background_capabilities"]["background_processing"] = (
            "processing" in background_modes
        )

        # 检查是否启用了扩展后台执行
        results["background_capabilities"]["extended_background"] = (
            "location" in background_modes
            or "voip" in background_modes
            or "processing" in background_modes
        )

    def _analyze_security_features(self, strings: Any, source_files: Any, results: Any) -> None:
        """
        分析安全功能实现

        参数:
            strings (str): 二进制字符串
            source_files (dict): 源代码文件
            results (dict): 结果字典
        """
        implemented_features = []
        missing_features = []

        # 检查每个安全功能的实现
        for feature, indicators in self.security_features.items():
            feature_implemented = False

            # 在二进制字符串中查找特征
            for indicator in indicators:
                if indicator in strings:
                    feature_implemented = True
                    break

            # 如果有源代码，也在源代码中搜索
            if not feature_implemented and source_files:
                for file_path, content in source_files.items():
                    for indicator in indicators:
                        if indicator in content:
                            feature_implemented = True
                            break
                    if feature_implemented:
                        break

            # 更新结果
            if feature_implemented:
                implemented_features.append(
                    {"feature": feature, "description": self._get_feature_description(feature)}
                )
            else:
                missing_features.append(
                    {"feature": feature, "description": self._get_feature_description(feature)}
                )

            # 更新特定功能标志
            if feature == "secure_termination":
                results["security_features"]["secure_termination"] = feature_implemented
            elif feature == "secure_background_transition":
                results["security_features"]["secure_background_transition"] = feature_implemented
            elif feature == "state_restoration":
                results["security_features"]["state_restoration"] = feature_implemented
            elif feature == "data_protection":
                results["security_features"]["data_protection"] = feature_implemented
            elif feature == "background_processing":
                results["security_features"]["secure_background_tasks"] = feature_implemented

        # 更新结果
        results["security_features"]["implemented_features"] = implemented_features
        results["security_features"]["missing_features"] = missing_features

    def _analyze_insecure_practices(self, strings: Any, source_files: Any, results: Any) -> None:
        """
        分析不安全实践

        参数:
            strings (str): 二进制字符串
            source_files (dict): 源代码文件
            results (dict): 结果字典
        """
        detected_practices = []

        # 检查每种不安全实践
        for practice, indicators in self.insecure_practices.items():
            practice_detected = False
            detected_indicators = []

            # 在二进制字符串中查找特征
            for indicator in indicators:
                if re.search(indicator, strings):
                    practice_detected = True
                    detected_indicators.append(indicator)

            # 如果有源代码，也在源代码中搜索
            if source_files:
                for file_path, content in source_files.items():
                    for indicator in indicators:
                        if re.search(indicator, content) and indicator not in detected_indicators:
                            practice_detected = True
                            detected_indicators.append(indicator)

            # 更新结果
            if practice_detected:
                detected_practices.append(
                    {
                        "practice": practice,
                        "description": self._get_practice_description(practice),
                        "indicators": detected_indicators,
                    }
                )

            # 更新特定实践标志
            if practice == "insecure_data_handling":
                results["insecure_practices"]["insecure_data_handling"] = practice_detected
            elif practice == "insecure_url_session":
                results["insecure_practices"]["insecure_url_session"] = practice_detected
            elif practice == "infinite_background_tasks":
                results["insecure_practices"]["infinite_background_tasks"] = practice_detected
            elif practice == "insecure_location_handling":
                results["insecure_practices"]["insecure_location_handling"] = practice_detected
            elif practice == "excessive_wake_up":
                results["insecure_practices"]["excessive_wake_up"] = practice_detected

        # 更新结果
        results["insecure_practices"]["detected_practices"] = detected_practices

    def _analyze_background_tasks(self, strings: Any, source_files: Any, results: Any) -> None:
        """
        分析后台任务使用

        参数:
            strings (str): 二进制字符串
            source_files (dict): 源代码文件
            results (dict): 结果字典
        """
        background_task_indicators = [
            "beginBackgroundTaskWithExpirationHandler:",
            "beginBackgroundTaskWithName:expirationHandler:",
            "endBackgroundTask:",
            "UIBackgroundTaskIdentifier",
            "UIMinimumKeepAliveTimeout",
            "UIApplicationBackgroundTaskIdentifier",
        ]

        background_tasks_detected = False

        # 在二进制字符串中查找特征
        for indicator in background_task_indicators:
            if indicator in strings:
                background_tasks_detected = True
                break

        # 如果有源代码，也在源代码中搜索
        if not background_tasks_detected and source_files:
            for file_path, content in source_files.items():
                for indicator in background_task_indicators:
                    if indicator in content:
                        background_tasks_detected = True
                        break
                if background_tasks_detected:
                    break

        # 更新结果
        results["background_capabilities"]["background_tasks"] = background_tasks_detected

        # 检查是否正确结束后台任务
        ends_background_tasks = "endBackgroundTask:" in strings
        if background_tasks_detected and not ends_background_tasks:
            # 在不安全实践中添加未结束的后台任务
            detected_practice = {
                "practice": "unended_background_tasks",
                "description": "检测到后台任务启动但未正确结束",
                "indicators": [
                    "beginBackgroundTaskWithExpirationHandler: without endBackgroundTask:"
                ],
            }
            results["insecure_practices"]["detected_practices"].append(detected_practice)

    def _assess_risk(self, results: Any) -> None:
        """
        评估风险

        参数:
            results (dict): 结果字典
        """
        # 初始风险分数
        risk_score = 0

        # 后台模式风险贡献
        risk_score += len(results["background_capabilities"]["risky_modes"]) * 10

        # 扩展后台执行风险贡献
        if results["background_capabilities"]["extended_background"]:
            risk_score += 15

        # 安全功能缺失风险贡献
        risk_score += len(results["security_features"]["missing_features"]) * 5

        # 不安全实践风险贡献
        risk_score += len(results["insecure_practices"]["detected_practices"]) * 15

        # 特定风险加权
        if results["insecure_practices"]["insecure_data_handling"]:
            risk_score += 10

        if results["insecure_practices"]["infinite_background_tasks"]:
            risk_score += 20

        if (
            results["background_capabilities"]["location_updates"]
            and results["insecure_practices"]["insecure_location_handling"]
        ):
            risk_score += 25

        # 确保风险分数在0-100范围内
        risk_score = min(100, max(0, risk_score))

        # 更新风险评估
        results["risk_assessment"]["risk_score"] = risk_score

        # 设置总体风险级别
        if risk_score >= 70:
            results["risk_assessment"]["overall_risk"] = "high"
        elif risk_score >= 40:
            results["risk_assessment"]["overall_risk"] = "medium"
        else:
            results["risk_assessment"]["overall_risk"] = "low"

        # 评估数据泄漏风险
        data_leakage_factors = (
            results["insecure_practices"]["insecure_data_handling"]
            or not results["security_features"]["data_protection"]
            or not results["security_features"]["secure_background_transition"]
        )

        if data_leakage_factors and len(results["background_capabilities"]["modes"]) > 0:
            results["risk_assessment"]["data_leakage_risk"] = "high"
        elif data_leakage_factors or len(results["background_capabilities"]["modes"]) > 0:
            results["risk_assessment"]["data_leakage_risk"] = "medium"
        else:
            results["risk_assessment"]["data_leakage_risk"] = "low"

        # 评估资源滥用风险
        resource_abuse_factors = (
            results["insecure_practices"]["infinite_background_tasks"]
            or results["insecure_practices"]["excessive_wake_up"]
            or results["background_capabilities"]["extended_background"]
        )

        if resource_abuse_factors and "location" in results["background_capabilities"]["modes"]:
            results["risk_assessment"]["resource_abuse_risk"] = "high"
        elif resource_abuse_factors or "location" in results["background_capabilities"]["modes"]:
            results["risk_assessment"]["resource_abuse_risk"] = "medium"
        else:
            results["risk_assessment"]["resource_abuse_risk"] = "low"

        # 评估用户隐私风险
        privacy_factors = (
            results["background_capabilities"]["location_updates"]
            or results["insecure_practices"]["insecure_location_handling"]
            or not results["security_features"]["data_protection"]
        )

        if privacy_factors and len(results["background_capabilities"]["risky_modes"]) > 0:
            results["risk_assessment"]["user_privacy_risk"] = "high"
        elif privacy_factors or len(results["background_capabilities"]["risky_modes"]) > 0:
            results["risk_assessment"]["user_privacy_risk"] = "medium"
        else:
            results["risk_assessment"]["user_privacy_risk"] = "low"

    def _generate_recommendations(self, results: Any) -> None:
        """
        生成建议

        参数:
            results (dict): 结果字典
        """
        recommendations = []

        # 根据缺失的安全功能生成建议
        for missing_feature in results["security_features"]["missing_features"]:
            feature = missing_feature["feature"]

            if feature == "secure_termination":
                recommendations.append("实现应用终止事件处理，确保在应用终止时安全地保存敏感数据")
            elif feature == "secure_background_transition":
                recommendations.append(
                    "实现前后台转换事件处理，确保进入后台时适当加密和保护敏感数据"
                )
            elif feature == "state_restoration":
                recommendations.append(
                    "实现状态恢复机制，确保应用在前后台切换时能够安全地保存和恢复状态"
                )
            elif feature == "data_protection":
                recommendations.append(
                    "使用iOS数据保护API (NSFileProtection) 保护文件数据，尤其是在应用处于后台时"
                )

        # 根据检测到的不安全实践生成建议
        for practice in results["insecure_practices"]["detected_practices"]:
            practice_type = practice["practice"]

            if practice_type == "insecure_data_handling":
                recommendations.append(
                    "避免在后台使用NSUserDefaults存储敏感信息，改用KeyChain或带有适当文件保护的加密存储"
                )
            elif practice_type == "insecure_url_session":
                recommendations.append(
                    "配置URL会话以安全处理后台下载，使用backgroundSessionConfiguration并实现适当的完成处理程序"
                )
            elif practice_type == "infinite_background_tasks":
                recommendations.append(
                    "避免在后台任务中使用无限循环，确保所有后台任务在合理时间内完成"
                )
            elif practice_type == "insecure_location_handling":
                recommendations.append(
                    "确保位置数据在后台模式下安全处理，使用显著位置变化而非持续更新，保护位置数据安全"
                )
            elif practice_type == "excessive_wake_up":
                recommendations.append(
                    "优化后台唤醒频率，避免过多唤醒设备，这会消耗电池并可能导致系统终止应用"
                )
            elif practice_type == "unended_background_tasks":
                recommendations.append(
                    "确保所有通过beginBackgroundTask启动的后台任务都使用endBackgroundTask正确结束"
                )

        # 根据应用功能和风险添加一般建议
        if results["background_capabilities"]["location_updates"]:
            recommendations.append(
                "仅在必要时才更新位置，考虑使用显著位置变化API以节省电量，并谨慎处理位置数据"
            )

        if results["background_capabilities"]["remote_notifications"]:
            recommendations.append(
                "确保远程通知处理在规定时间内完成，不要在通知处理中启动长时间运行的任务"
            )

        if results["background_capabilities"]["background_tasks"]:
            recommendations.append("确保设置合适的后台任务超时处理，避免资源泄漏和应用被系统终止")

        # 根据风险级别添加特定建议
        if results["risk_assessment"]["overall_risk"] == "high":
            recommendations.append(
                "紧急：应用后台处理存在严重安全风险，需要全面审查和修复后台处理代码"
            )

        if results["risk_assessment"]["data_leakage_risk"] == "high":
            recommendations.append(
                "高风险：应用可能在后台泄露敏感数据，优先实现文件加密和安全数据处理"
            )

        if results["risk_assessment"]["resource_abuse_risk"] == "high":
            recommendations.append(
                "高风险：应用可能过度使用后台资源，优化后台任务以避免电池消耗和系统终止"
            )

        # 添加一般性最佳实践建议
        recommendations.append("遵循最小权限原则，只请求必要的后台模式和功能")
        recommendations.append("定期检查后台处理代码，确保安全处理和保护敏感数据")
        recommendations.append("提供明确的隐私政策，告知用户后台收集和处理的数据")

        # 更新结果
        results["recommendations"] = recommendations

    def _get_feature_description(self, feature: Any) -> Any:
        """
        获取安全功能描述

        参数:
            feature (str): 功能名称

        返回:
            str: 功能描述
        """
        descriptions = {
            "secure_termination": "在应用终止时安全处理数据和状态",
            "secure_background_transition": "在应用进入后台时加密和保护数据",
            "state_restoration": "安全地保存和恢复应用状态",
            "data_protection": "使用iOS数据保护API保护文件数据",
            "background_fetch": "使用合适的后台获取功能更新内容",
            "background_processing": "正确管理后台任务生命周期",
            "background_url_session": "使用安全配置的后台URL会话",
        }

        return descriptions.get(feature, "未知安全功能")

    def _get_practice_description(self, practice: Any) -> Any:
        """
        获取不安全实践描述

        参数:
            practice (str): 实践名称

        返回:
            str: 实践描述
        """
        descriptions = {
            "insecure_data_handling": "在后台不安全地处理敏感数据",
            "insecure_url_session": "不安全的URL会话配置",
            "infinite_background_tasks": "使用可能无限运行的后台任务",
            "insecure_location_handling": "不安全地处理位置数据",
            "excessive_wake_up": "过度频繁地唤醒设备",
            "unended_background_tasks": "后台任务未正确结束",
        }

        return descriptions.get(practice, "未知不安全实践")
