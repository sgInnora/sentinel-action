#!/usr/bin/env python3
"""
应用沙盒配置分析器

分析iOS应用沙盒配置和安全边界设置。

作者: Claude
日期: 2025年4月20日
版本: 0.1.0
"""

import logging
import os
import plistlib
import re
from pathlib import Path
from typing import Any


# 配置日志
logger = logging.getLogger(__name__)


class AppSandboxAnalyzer:
    """应用沙盒配置分析器类"""

    def __init__(self) -> None:
        """初始化分析器"""
        # 文件共享权限
        self.file_sharing_key = "UIFileSharingEnabled"

        # 应用组权限
        self.app_groups_key = "com.apple.security.application-groups"

        # 沙盒特殊权限
        self.sandbox_entitlements = [
            "com.apple.security.app-sandbox",
            "com.apple.security.network.client",
            "com.apple.security.network.server",
            "com.apple.security.files.user-selected.read-only",
            "com.apple.security.files.user-selected.read-write",
            "com.apple.security.files.downloads.read-only",
            "com.apple.security.files.downloads.read-write",
            "com.apple.security.files.pictures.read-only",
            "com.apple.security.files.pictures.read-write",
            "com.apple.security.files.music.read-only",
            "com.apple.security.files.music.read-write",
            "com.apple.security.files.movies.read-only",
            "com.apple.security.files.movies.read-write",
            "com.apple.security.personal-information.location",
            "com.apple.security.personal-information.calendars",
            "com.apple.security.personal-information.addressbook",
            "com.apple.security.personal-information.photos-library",
            "com.apple.security.device.audio-input",
            "com.apple.security.device.camera",
            "com.apple.security.device.microphone",
            "com.apple.security.device.usb",
            "com.apple.security.device.bluetooth",
            "com.apple.security.print",
            "com.apple.security.network.client",
            "com.apple.security.network.server",
            "com.apple.security.cs.allow-jit",
            "com.apple.security.cs.allow-unsigned-executable-memory",
            "com.apple.security.cs.allow-dyld-environment-variables",
            "com.apple.security.cs.disable-library-validation",
            "com.apple.security.cs.disable-executable-page-protection",
            "com.apple.security.cs.debugger",
        ]

        # 危险的沙盒权限
        self.dangerous_entitlements = [
            "com.apple.security.cs.allow-jit",
            "com.apple.security.cs.allow-unsigned-executable-memory",
            "com.apple.security.cs.allow-dyld-environment-variables",
            "com.apple.security.cs.disable-library-validation",
            "com.apple.security.cs.disable-executable-page-protection",
            "com.apple.security.cs.debugger",
            "com.apple.developer.kernel.extended-virtual-addressing",
            "com.apple.developer.kernel.increased-memory-limit",
            "com.apple.private.security.no-sandbox",
            "seatbelt-profiles",
            "com.apple.rootless.storage.managed-by-device",
        ]

        # macOS弱沙盒配置
        self.weak_sandbox_profiles = [
            "com.apple.security.temporary-exception",
            "com.apple.security.exception",
            "com.apple.private.security.exception",
        ]

        # 数据容器和应用组常见问题
        self.data_container_issues = [
            "NSUbiquitousContainers",
            "NSPrivacyAccessedAPICategoryFileProviderDomain",
            "NSPrivacyAccessedAPICategoryUserDefaults",
        ]

    def analyze(self, app_data: Any) -> Any:
        """
        分析应用沙盒配置和安全边界

        参数:
            app_data (dict): 应用分析数据

        返回:
            dict: 沙盒分析结果
        """
        results = {
            "sandbox_configuration": {
                "file_sharing_enabled": False,
                "app_groups": [],
                "entitlements": {},
                "dangerous_entitlements": [],
                "weak_sandbox_settings": [],
                "data_container_issues": [],
                "custom_url_schemes": [],
                "universal_links": [],
            },
            "security_assessment": {
                "sandbox_strength": "strong",  # strong, moderate, weak, very_weak
                "data_exposure_risk": "low",  # low, medium, high
                "boundary_issues": [],
                "risk_score": 0,  # 0-100, 越高风险越大
            },
            "recommendations": [],
        }

        # 提取元数据和授权文件
        metadata = app_data.get("metadata", {})
        entitlements = app_data.get("binary", {}).get("entitlements", {})

        # 分析文件共享设置
        self._analyze_file_sharing(metadata, results)

        # 分析应用组
        self._analyze_app_groups(entitlements, results)

        # 分析沙盒权限
        self._analyze_sandbox_entitlements(entitlements, results)

        # 分析URL方案和通用链接
        self._analyze_url_schemes_and_links(metadata, results)

        # 分析数据容器配置
        self._analyze_data_containers(metadata, results)

        # 评估沙盒强度
        self._assess_sandbox_strength(results)

        # 评估数据暴露风险
        self._assess_data_exposure_risk(results)

        # 生成安全建议
        self._generate_recommendations(results)

        # 计算风险评分
        self._calculate_risk_score(results)

        return results

    def _analyze_file_sharing(self, metadata: Any, results: Any) -> None:
        """分析文件共享设置"""
        file_sharing_enabled = False

        # 检查Info.plist中的文件共享设置
        if self.file_sharing_key in metadata.get("raw_data", {}):
            file_sharing_enabled = bool(metadata["raw_data"][self.file_sharing_key])

        results["sandbox_configuration"]["file_sharing_enabled"] = file_sharing_enabled

        if file_sharing_enabled:
            results["security_assessment"]["boundary_issues"].append(
                {
                    "type": "file_sharing_enabled",
                    "description": "应用启用了文件共享，可能导致敏感数据暴露",
                    "impact": "用户可以通过iTunes访问应用的Documents目录，敏感数据可能被意外共享",
                }
            )

    def _analyze_app_groups(self, entitlements: Any, results: Any) -> None:
        """分析应用组设置"""
        app_groups = []

        if self.app_groups_key in entitlements:
            app_groups = entitlements[self.app_groups_key]
            if not isinstance(app_groups, list):
                app_groups = [app_groups]

        results["sandbox_configuration"]["app_groups"] = app_groups

        if app_groups:
            # 检查应用组命名格式是否规范
            for group in app_groups:
                if not group.startswith("group."):
                    results["security_assessment"]["boundary_issues"].append(
                        {
                            "type": "non_standard_app_group",
                            "description": f"应用组 {group} 使用了非标准命名格式",
                            "impact": "可能导致应用组识别和访问控制问题",
                        }
                    )

    def _analyze_sandbox_entitlements(self, entitlements: Any, results: Any) -> None:
        """分析沙盒权限设置"""
        sandbox_entitlements = {}
        dangerous_entitlements = []
        weak_sandbox_settings = []

        for ent in self.sandbox_entitlements:
            if ent in entitlements:
                value = entitlements[ent]
                sandbox_entitlements[ent] = value

                # 检查危险权限
                if ent in self.dangerous_entitlements:
                    dangerous_entitlements.append({"entitlement": ent, "value": value})

        # 检查macOS弱沙盒配置
        for profile in self.weak_sandbox_profiles:
            if profile in entitlements:
                weak_sandbox_settings.append({"profile": profile, "value": entitlements[profile]})

        results["sandbox_configuration"]["entitlements"] = sandbox_entitlements
        results["sandbox_configuration"]["dangerous_entitlements"] = dangerous_entitlements
        results["sandbox_configuration"]["weak_sandbox_settings"] = weak_sandbox_settings

        # 添加安全边界问题
        for dangerous in dangerous_entitlements:
            results["security_assessment"]["boundary_issues"].append(
                {
                    "type": "dangerous_entitlement",
                    "description": f"应用使用了危险的授权 {dangerous['entitlement']}",
                    "impact": "可能削弱沙盒保护，允许执行不安全的代码或绕过安全限制",
                }
            )

        for weak in weak_sandbox_settings:
            results["security_assessment"]["boundary_issues"].append(
                {
                    "type": "weak_sandbox_setting",
                    "description": f"应用配置了弱沙盒设置 {weak['profile']}",
                    "impact": "可能允许应用绕过某些沙盒限制，增加安全风险",
                }
            )

    def _analyze_url_schemes_and_links(self, metadata: Any, results: Any) -> None:
        """分析URL方案和通用链接"""
        url_schemes = []
        universal_links = []

        # 提取URL方案
        if "CFBundleURLTypes" in metadata.get("raw_data", {}):
            for url_type in metadata["raw_data"]["CFBundleURLTypes"]:
                if "CFBundleURLSchemes" in url_type:
                    for scheme in url_type["CFBundleURLSchemes"]:
                        url_schemes.append(
                            {"scheme": scheme, "name": url_type.get("CFBundleURLName", "")}
                        )

        # 提取通用链接（Associated Domains）
        if "com.apple.developer.associated-domains" in metadata.get("raw_data", {}):
            domains = metadata["raw_data"]["com.apple.developer.associated-domains"]
            if isinstance(domains, list):
                for domain in domains:
                    if domain.startswith("applinks:"):
                        universal_links.append(domain[9:])  # 删除"applinks:"前缀

        results["sandbox_configuration"]["custom_url_schemes"] = url_schemes
        results["sandbox_configuration"]["universal_links"] = universal_links

        # 检查不安全的URL方案处理
        if url_schemes:
            # 检查是否有过于通用的URL方案
            generic_schemes = [
                scheme["scheme"] for scheme in url_schemes if len(scheme["scheme"]) < 3
            ]
            if generic_schemes:
                results["security_assessment"]["boundary_issues"].append(
                    {
                        "type": "generic_url_scheme",
                        "description": f"应用使用了过于通用的URL方案: {', '.join(generic_schemes)}",
                        "impact": "可能导致URL方案冲突或URL方案劫持攻击",
                    }
                )

            # 检查是否缺少方案名称
            unnamed_schemes = [scheme["scheme"] for scheme in url_schemes if not scheme["name"]]
            if unnamed_schemes:
                results["security_assessment"]["boundary_issues"].append(
                    {
                        "type": "unnamed_url_scheme",
                        "description": f"应用的URL方案缺少名称: {', '.join(unnamed_schemes)}",
                        "impact": "可能导致URL方案识别和权限控制问题",
                    }
                )

    def _analyze_data_containers(self, metadata: Any, results: Any) -> None:
        """分析数据容器配置"""
        data_container_issues = []

        for issue_key in self.data_container_issues:
            if issue_key in metadata.get("raw_data", {}):
                data_container_issues.append(
                    {"key": issue_key, "value": metadata["raw_data"][issue_key]}
                )

        results["sandbox_configuration"]["data_container_issues"] = data_container_issues

        # 分析iCloud容器配置
        if "NSUbiquitousContainers" in metadata.get("raw_data", {}):
            icloud_containers = metadata["raw_data"]["NSUbiquitousContainers"]
            if not all(
                container.get("NSUbiquitousContainerIsDocumentScopePublic") is False
                for container in icloud_containers.values()
                if "NSUbiquitousContainerIsDocumentScopePublic" in container
            ):
                results["security_assessment"]["boundary_issues"].append(
                    {
                        "type": "public_icloud_container",
                        "description": "应用配置了公共iCloud容器",
                        "impact": "可能导致敏感数据被其他应用访问",
                    }
                )

    def _assess_sandbox_strength(self, results: Any) -> None:
        """评估沙盒强度"""
        # 计算危险点数
        danger_points = (
            len(results["sandbox_configuration"]["dangerous_entitlements"]) * 3
            + len(results["sandbox_configuration"]["weak_sandbox_settings"]) * 2
            + (1 if results["sandbox_configuration"]["file_sharing_enabled"] else 0)
        )

        # 根据危险点数评估沙盒强度
        if danger_points == 0:
            results["security_assessment"]["sandbox_strength"] = "strong"
        elif danger_points <= 2:
            results["security_assessment"]["sandbox_strength"] = "moderate"
        elif danger_points <= 5:
            results["security_assessment"]["sandbox_strength"] = "weak"
        else:
            results["security_assessment"]["sandbox_strength"] = "very_weak"

    def _assess_data_exposure_risk(self, results: Any) -> None:
        """评估数据暴露风险"""
        # 计算暴露风险点数
        exposure_points = (
            (1 if results["sandbox_configuration"]["file_sharing_enabled"] else 0)
            + len(results["sandbox_configuration"]["app_groups"]) * 0.5
            + len(results["sandbox_configuration"]["data_container_issues"])
            + (0.5 * len(results["sandbox_configuration"]["custom_url_schemes"]))
        )

        # 根据暴露风险点数评估数据暴露风险
        if exposure_points < 1:
            results["security_assessment"]["data_exposure_risk"] = "low"
        elif exposure_points < 3:
            results["security_assessment"]["data_exposure_risk"] = "medium"
        else:
            results["security_assessment"]["data_exposure_risk"] = "high"

    def _generate_recommendations(self, results: Any) -> None:
        """生成安全建议"""
        recommendations = []

        # 根据沙盒强度生成建议
        if results["security_assessment"]["sandbox_strength"] in ["weak", "very_weak"]:
            recommendations.append("移除不必要的危险授权，特别是Code Signing相关的授权")
            recommendations.append("避免使用自定义沙盒配置文件和沙盒例外")

        # 根据数据暴露风险生成建议
        if results["security_assessment"]["data_exposure_risk"] != "low":
            if results["sandbox_configuration"]["file_sharing_enabled"]:
                recommendations.append(
                    "如果不必要，禁用文件共享功能，或确保敏感数据不存储在Documents目录中"
                )

            if results["sandbox_configuration"]["app_groups"]:
                recommendations.append("审查应用组共享数据，确保只共享必要的非敏感数据")

        # URL方案相关建议
        if results["sandbox_configuration"]["custom_url_schemes"]:
            recommendations.append("确保所有URL方案处理都进行适当的输入验证，防止注入攻击")
            recommendations.append("使用唯一且特定的URL方案名称，避免冲突和劫持")

        # 通用建议
        recommendations.append("遵循最小权限原则，只请求应用功能所必需的权限")
        recommendations.append("确保应用组和数据容器的访问控制得到正确实现")
        recommendations.append("定期审查应用沙盒配置，移除不再需要的权限")

        results["recommendations"] = recommendations

    def _calculate_risk_score(self, results: Any) -> None:
        """计算风险评分"""
        # 基础风险评分
        base_score = 0

        # 沙盒强度贡献
        sandbox_strength_scores = {"strong": 0, "moderate": 20, "weak": 40, "very_weak": 70}
        base_score += sandbox_strength_scores.get(
            results["security_assessment"]["sandbox_strength"], 0
        )

        # 数据暴露风险贡献
        data_exposure_scores = {"low": 0, "medium": 15, "high": 30}
        base_score += data_exposure_scores.get(
            results["security_assessment"]["data_exposure_risk"], 0
        )

        # 边界问题贡献
        base_score += len(results["security_assessment"]["boundary_issues"]) * 5

        # 确保评分在0-100范围内
        risk_score = min(100, max(0, base_score))

        results["security_assessment"]["risk_score"] = risk_score
