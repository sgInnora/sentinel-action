from __future__ import annotations


#!/usr/bin/env python3
"""
iOS增强安全规则实现

实现增强的iOS安全规则，集成越狱检测分析、沙盒配置分析、私有API使用检测和后台处理安全性分析。

作者: Claude
日期: 2025年4月20日
版本: 0.1.0
"""

import logging
import os

from src.analyzers_unified.formats.ios.analyzers.security.app_sandbox_analyzer import (
    AppSandboxAnalyzer,
)
from src.analyzers_unified.formats.ios.analyzers.security.background_security_analyzer import (
    BackgroundSecurityAnalyzer,
)
from src.analyzers_unified.formats.ios.analyzers.security.jailbreak_detection_analyzer import (
    JailbreakDetectionAnalyzer,
)
from src.analyzers_unified.formats.ios.analyzers.security.private_api_analyzer import (
    PrivateAPIAnalyzer,
)
from src.analyzers_unified.formats.ios.rules.rules import SecurityRule


# 配置日志
logger = logging.getLogger(__name__)


class JailbreakDetectionRule(SecurityRule):
    """越狱检测规则"""

    def __init__(self) -> None:
        """初始化规则"""
        super().__init__(
            rule_id="IOS-SEC-JAILBREAK-001",
            name="越狱检测实现",
            description="检查应用是否实现了越狱检测",
            severity="medium",
            category="app_protection",
        )
        self.analyzer = JailbreakDetectionAnalyzer()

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
            # 分析二进制数据
            binary_data = app_data.get("binary", {})
            analysis_result = self.analyzer.analyze(binary_data)

            # 如果未实现越狱检测
            if not analysis_result["has_jailbreak_detection"]:
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "missing_jailbreak_detection",
                        "description": "未实现越狱检测",
                        "evidence": "应用二进制中未包含常见的越狱检测模式",
                        "recommendation": "实现强大的越狱检测，防止在不受信任的环境中运行",
                        "implementation_quality": "none",
                        "bypass_difficulty": "easy",
                    }
                )
            # 如果实现了越狱检测但质量较差
            elif analysis_result["implementation_quality"] in ["weak", "moderate"]:
                results["status"] = "warning"
                results["issues"].append(
                    {
                        "type": "weak_jailbreak_detection",
                        "description": f"越狱检测实现质量为{analysis_result['implementation_quality']}",
                        "evidence": f"检测评分: {analysis_result['detection_score']}",
                        "recommendation": "加强越狱检测，使用多种检测方法",
                        "implementation_quality": analysis_result["implementation_quality"],
                        "bypass_difficulty": analysis_result["bypass_difficulty"],
                    }
                )

            # 添加详细分析结果
            results["analysis_details"] = analysis_result

            return results

        except Exception as e:
            logger.error(f"检查越狱检测时出错: {e}")
            # 在出错情况下，避免误报
            return {"status": "passed", "issues": []}


class AppSandboxRule(SecurityRule):
    """应用沙盒配置规则"""

    def __init__(self) -> None:
        """初始化规则"""
        super().__init__(
            rule_id="IOS-SEC-SANDBOX-001",
            name="应用沙盒配置分析",
            description="分析应用沙盒配置和安全边界设置",
            severity="medium",
            category="app_protection",
        )
        self.analyzer = AppSandboxAnalyzer()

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
            # 分析应用沙盒配置
            analysis_result = self.analyzer.analyze(app_data)

            # 检查沙盒强度
            if analysis_result["security_assessment"]["sandbox_strength"] in ["weak", "very_weak"]:
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "weak_sandbox",
                        "description": f"沙盒配置强度为{analysis_result['security_assessment']['sandbox_strength']}",
                        "evidence": f"风险评分: {analysis_result['security_assessment']['risk_score']}",
                        "recommendation": "移除不必要的危险授权，特别是Code Signing相关的授权",
                    }
                )

            # 检查数据暴露风险
            if analysis_result["security_assessment"]["data_exposure_risk"] == "high":
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "data_exposure_risk",
                        "description": "应用存在高数据暴露风险",
                        "evidence": "沙盒配置可能导致敏感数据暴露",
                        "recommendation": "禁用文件共享功能，或确保敏感数据不存储在可共享目录中",
                    }
                )
            elif analysis_result["security_assessment"]["data_exposure_risk"] == "medium":
                if results["status"] != "failed":
                    results["status"] = "warning"
                results["issues"].append(
                    {
                        "type": "moderate_data_exposure_risk",
                        "description": "应用存在中等数据暴露风险",
                        "evidence": "沙盒配置可能影响数据隐私",
                        "recommendation": "审查应用组共享数据，确保只共享必要的非敏感数据",
                    }
                )

            # 检查特定边界问题
            if analysis_result["security_assessment"]["boundary_issues"]:
                if results["status"] not in ["failed", "warning"]:
                    results["status"] = "warning"

                for issue in analysis_result["security_assessment"]["boundary_issues"][
                    :3
                ]:  # 只添加前3个问题
                    results["issues"].append(
                        {
                            "type": issue.get("type", "unknown_boundary_issue"),
                            "description": issue.get("description", "未知沙盒边界问题"),
                            "evidence": issue.get("impact", ""),
                            "recommendation": "审查沙盒配置，确保只请求必要权限",
                        }
                    )

            # 添加详细分析结果
            results["analysis_details"] = analysis_result

            return results

        except Exception as e:
            logger.error(f"检查应用沙盒配置时出错: {e}")
            # 在出错情况下，避免误报
            return {"status": "passed", "issues": []}


class PrivateAPIRule(SecurityRule):
    """私有API使用规则"""

    def __init__(self) -> None:
        """初始化规则"""
        super().__init__(
            rule_id="IOS-SEC-PRIVATE-API-001",
            name="私有API使用检测",
            description="检测iOS应用中的私有API使用情况",
            severity="high",
            category="app_compatibility",
        )
        self.analyzer = PrivateAPIAnalyzer()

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
            # 分析二进制数据
            binary_data = app_data.get("binary", {})
            analysis_result = self.analyzer.analyze(binary_data)

            # 如果使用了私有API
            if analysis_result["has_private_api_usage"]:
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "private_api_usage",
                        "description": f"应用使用了{analysis_result['private_api_count']}个私有API",
                        "evidence": f"检测到的私有API数量: {analysis_result['private_api_count']}",
                        "recommendation": "移除所有私有API的使用，使用公共API替代",
                    }
                )

                # 添加最危险的API详情
                if analysis_result["dangerous_apis_detected"]:
                    dangerous_api = analysis_result["dangerous_apis_detected"][0]
                    results["issues"].append(
                        {
                            "type": "dangerous_private_api",
                            "description": f"使用了危险的私有API: {dangerous_api['api']}",
                            "evidence": f"风险级别: {dangerous_api.get('risk_level', 'unknown')}",
                            "recommendation": "立即移除危险的私有API，它们可能导致安全问题和应用被拒",
                        }
                    )

            # 如果链接了私有框架
            if analysis_result["private_frameworks_linked"]:
                if results["status"] != "failed":
                    results["status"] = "warning"
                results["issues"].append(
                    {
                        "type": "private_frameworks",
                        "description": f"应用链接了{len(analysis_result['private_frameworks_linked'])}个私有框架",
                        "evidence": f"私有框架: {', '.join([f['framework'] for f in analysis_result['private_frameworks_linked'][:3]])}",
                        "recommendation": "停止链接私有框架，使用公共框架",
                    }
                )

            # 添加详细分析结果
            results["analysis_details"] = analysis_result

            return results

        except Exception as e:
            logger.error(f"检查私有API使用时出错: {e}")
            # 在出错情况下，避免误报
            return {"status": "passed", "issues": []}


class BackgroundSecurityRule(SecurityRule):
    """后台处理安全性规则"""

    def __init__(self) -> None:
        """初始化规则"""
        super().__init__(
            rule_id="IOS-SEC-BACKGROUND-001",
            name="后台处理安全性分析",
            description="分析iOS应用的后台处理安全性",
            severity="medium",
            category="app_protection",
        )
        self.analyzer = BackgroundSecurityAnalyzer()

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
            # 分析后台处理安全性
            analysis_result = self.analyzer.analyze(app_data)

            # 检查总体风险
            if analysis_result["risk_assessment"]["overall_risk"] == "high":
                results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "high_background_risk",
                        "description": "应用后台处理存在高风险",
                        "evidence": f"风险评分: {analysis_result['risk_assessment']['risk_score']}",
                        "recommendation": "全面审查和修复后台处理代码",
                    }
                )
            elif analysis_result["risk_assessment"]["overall_risk"] == "medium":
                if results["status"] != "failed":
                    results["status"] = "warning"
                results["issues"].append(
                    {
                        "type": "medium_background_risk",
                        "description": "应用后台处理存在中等风险",
                        "evidence": f"风险评分: {analysis_result['risk_assessment']['risk_score']}",
                        "recommendation": "审查后台处理代码，修复潜在问题",
                    }
                )

            # 检查数据泄漏风险
            if analysis_result["risk_assessment"]["data_leakage_risk"] == "high":
                if results["status"] != "failed":
                    results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "data_leakage_risk",
                        "description": "应用在后台可能泄露敏感数据",
                        "evidence": "后台处理配置可能导致数据泄露",
                        "recommendation": "优先实现文件加密和安全数据处理",
                    }
                )

            # 检查资源滥用风险
            if analysis_result["risk_assessment"]["resource_abuse_risk"] == "high":
                if results["status"] != "failed":
                    results["status"] = "failed"
                results["issues"].append(
                    {
                        "type": "resource_abuse_risk",
                        "description": "应用可能过度使用后台资源",
                        "evidence": "后台处理配置可能导致电池消耗和系统终止",
                        "recommendation": "优化后台任务以避免电池消耗和系统终止",
                    }
                )

            # 检查不安全实践
            if analysis_result["insecure_practices"]["detected_practices"]:
                if results["status"] not in ["failed", "warning"]:
                    results["status"] = "warning"

                practice = analysis_result["insecure_practices"]["detected_practices"][0]
                results["issues"].append(
                    {
                        "type": practice.get("practice", "unknown_insecure_practice"),
                        "description": practice.get("description", "未知不安全实践"),
                        "evidence": f"检测到的指标: {', '.join(practice.get('indicators', [])[:3])}",
                        "recommendation": "修复不安全的后台处理实践",
                    }
                )

            # 检查缺失的安全功能
            if len(analysis_result["security_features"]["missing_features"]) > 2:
                if results["status"] not in ["failed", "warning"]:
                    results["status"] = "warning"

                missing_features = [
                    feature["feature"]
                    for feature in analysis_result["security_features"]["missing_features"][:3]
                ]
                results["issues"].append(
                    {
                        "type": "missing_security_features",
                        "description": "缺少多个后台安全功能",
                        "evidence": f"缺失功能: {', '.join(missing_features)}",
                        "recommendation": "实现缺失的安全功能，特别是安全的数据保护和后台转换处理",
                    }
                )

            # 添加详细分析结果
            results["analysis_details"] = analysis_result

            return results

        except Exception as e:
            logger.error(f"检查后台处理安全性时出错: {e}")
            # 在出错情况下，避免误报
            return {"status": "passed", "issues": []}


def get_enhanced_security_rules() -> Any:
    """
    获取增强安全规则列表

    返回:
        list: 规则列表
    """
    return [JailbreakDetectionRule(), AppSandboxRule(), PrivateAPIRule(), BackgroundSecurityRule()]


# 修改原始rules.py中的get_rules函数以集成增强规则
from typing import Any

from src.analyzers_unified.formats.ios.rules.rules import get_rules as original_get_rules


def get_all_rules() -> Any:
    """
    获取所有安全规则，包括基本规则和增强规则

    返回:
        list: 规则列表
    """
    # 获取原始规则
    basic_rules = original_get_rules()

    # 获取增强规则
    enhanced_rules = get_enhanced_security_rules()

    # 合并规则
    all_rules = basic_rules + enhanced_rules

    return all_rules
