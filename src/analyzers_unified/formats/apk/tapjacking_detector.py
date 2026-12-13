#!/usr/bin/env python3
"""
Tapjacking/Overlay Attack 检测器
=================================

检测Android应用中的Tapjacking和点击劫持漏洞。包括：
- SYSTEM_ALERT_WINDOW权限检查
- filterTouchesWhenObscured属性检查
- FLAG_SECURE标志使用检测
- 点击劫持向量检测
- WebView覆盖攻击检测

参考标准：
- CWE-1021: Improper Restriction of Rendered UI Layers
- CWE-346: Origin Validation Error
- OWASP Mobile Top 10 (M1: Improper Platform Usage)
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


logger = logging.getLogger(__name__)


# ─── Enums ────────────────────────────────────────────────────────────


class TapjackingType(Enum):
    """Tapjacking漏洞类型"""

    OVERLAY_PERMISSION = "overlay_permission"
    MISSING_FILTER_TOUCHES = "missing_filter_touches"
    MISSING_FLAG_SECURE = "missing_flag_secure"
    WEBVIEW_OVERLAY = "webview_overlay"
    CLICKJACKING = "clickjacking"


@dataclass
class TapjackingFinding:
    """Tapjacking发现项"""

    finding_type: TapjackingType
    component: str  # Activity/Service/WebView名称
    description: str
    severity: Severity
    remediation: str


@dataclass
class TapjackingResult:
    """Tapjacking分析结果"""

    findings: List[TapjackingFinding] = field(default_factory=list)
    risk_score: float = 0.0
    vulnerable_activities: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


# ─── Detector ─────────────────────────────────────────────────────────


class TapjackingDetector:
    """Tapjacking/Overlay Attack 检测器"""

    def __init__(self) -> None:
        """初始化检测器"""
        self.sensitive_activities = [
            "LoginActivity",
            "AuthActivity",
            "PaymentActivity",
            "SetupActivity",
            "SettingsActivity",
            "PermissionActivity",
        ]
        self.risky_permissions = [
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.DRAW_OVERLAYS",
            "android.permission.PACKAGE_USAGE_STATS",
        ]

    def analyze(self, apk_info: Dict[str, Any]) -> TapjackingResult:
        """
        完整的Tapjacking分析

        Args:
            apk_info: APK信息，包含以下可选字段：
                - manifest: 解析后的manifest dict或XML字符串
                - activities: Activity列表
                - webviews: WebView配置列表
                - strings: 字符串常量列表

        Returns:
            TapjackingResult: 分析结果
        """
        result = TapjackingResult()

        try:
            manifest = apk_info.get("manifest", {})
            activities = apk_info.get("activities", [])
            webviews = apk_info.get("webviews", [])

            # 检查SYSTEM_ALERT_WINDOW权限
            overlay_findings = self.check_overlay_permission(manifest)
            result.findings.extend(overlay_findings)

            # 检查filterTouchesWhenObscured属性
            filter_findings = self.check_filter_touch_events(activities)
            result.findings.extend(filter_findings)

            # 检查FLAG_SECURE使用
            flag_secure_findings = self.check_flag_secure(activities)
            result.findings.extend(flag_secure_findings)

            # 检测点击劫持向量
            clickjacking_findings = self.detect_clickjacking_vectors(apk_info)
            result.findings.extend(clickjacking_findings)

            # 分析WebView配置
            webview_findings = self.analyze_webview_config(webviews)
            result.findings.extend(webview_findings)

            # 计算风险评分
            result.risk_score = self.calculate_risk_score(result.findings)

            # 提取易受攻击的activity
            result.vulnerable_activities = list(
                set(
                    f.component
                    for f in result.findings
                    if f.finding_type != TapjackingType.MISSING_FLAG_SECURE
                )
            )

            # 生成建议
            result.recommendations = self._generate_recommendations(result.findings)

        except Exception as e:
            logger.error(f"Tapjacking分析失败: {e}")

        return result

    def check_overlay_permission(self, manifest: Dict[str, Any]) -> List[TapjackingFinding]:
        """
        检查SYSTEM_ALERT_WINDOW权限使用

        Args:
            manifest: 解析后的manifest字典

        Returns:
            发现列表
        """
        findings = []

        try:
            permissions = manifest.get("permissions", [])
            if isinstance(permissions, str):
                permissions = [permissions]

            for perm in permissions:
                if "SYSTEM_ALERT_WINDOW" in perm or "DRAW_OVERLAYS" in perm:
                    findings.append(
                        TapjackingFinding(
                            finding_type=TapjackingType.OVERLAY_PERMISSION,
                            component="Application",
                            description=f"应用请求 {perm} 权限，可能用于覆盖攻击",
                            severity=Severity.HIGH,
                            remediation="仅在必要时请求此权限，并实施用户同意机制",
                        )
                    )
                    break

        except Exception as e:
            logger.warning(f"检查覆盖权限失败: {e}")

        return findings

    def check_filter_touch_events(
        self, activities: List[Dict[str, Any]]
    ) -> List[TapjackingFinding]:
        """
        检查filterTouchesWhenObscured属性使用

        Args:
            activities: Activity列表

        Returns:
            发现列表
        """
        findings = []

        try:
            if not activities:
                return findings

            for activity in activities:
                activity_name = activity.get("name", "Unknown")

                # 检查是否使用了filterTouchesWhenObscured
                filter_touches = activity.get("filterTouchesWhenObscured", False)

                if not filter_touches:
                    # 如果是敏感activity，缺少此属性是问题
                    if any(sensitive in activity_name for sensitive in self.sensitive_activities):
                        findings.append(
                            TapjackingFinding(
                                finding_type=TapjackingType.MISSING_FILTER_TOUCHES,
                                component=activity_name,
                                description=f"敏感Activity {activity_name} 未设置 filterTouchesWhenObscured",
                                severity=Severity.MEDIUM,
                                remediation='在manifest中设置 android:filterTouchesWhenObscured="true"',
                            )
                        )

        except Exception as e:
            logger.warning(f"检查filterTouchesWhenObscured失败: {e}")

        return findings

    def check_flag_secure(self, activities: List[Dict[str, Any]]) -> List[TapjackingFinding]:
        """
        检查FLAG_SECURE标志使用

        Args:
            activities: Activity列表

        Returns:
            发现列表
        """
        findings = []

        try:
            if not activities:
                return findings

            for activity in activities:
                activity_name = activity.get("name", "Unknown")
                flags = activity.get("window_flags", [])

                # 检查是否使用FLAG_SECURE
                has_flag_secure = any("FLAG_SECURE" in str(flag) for flag in flags)

                # 对于敏感activity，缺少FLAG_SECURE
                if not has_flag_secure:
                    if any(sensitive in activity_name for sensitive in self.sensitive_activities):
                        findings.append(
                            TapjackingFinding(
                                finding_type=TapjackingType.MISSING_FLAG_SECURE,
                                component=activity_name,
                                description=f"敏感Activity {activity_name} 未使用 FLAG_SECURE",
                                severity=Severity.MEDIUM,
                                remediation="在Activity代码中使用 getWindow().setFlags(FLAG_SECURE, FLAG_SECURE)",
                            )
                        )

        except Exception as e:
            logger.warning(f"检查FLAG_SECURE失败: {e}")

        return findings

    def detect_clickjacking_vectors(self, apk_info: Dict[str, Any]) -> List[TapjackingFinding]:
        """
        检测点击劫持向量

        Args:
            apk_info: APK信息

        Returns:
            发现列表
        """
        findings = []

        try:
            layout_data = apk_info.get("layout_data", {})
            strings = apk_info.get("strings", [])

            # 检查是否有隐藏元素或透明度设置
            for component, config in layout_data.items():
                # 检查透明度
                if config.get("alpha", 1.0) < 0.5:
                    findings.append(
                        TapjackingFinding(
                            finding_type=TapjackingType.CLICKJACKING,
                            component=component,
                            description=f"组件 {component} 具有低透明度 (alpha={config.get('alpha')})",
                            severity=Severity.MEDIUM,
                            remediation="避免使用低透明度组件进行敏感操作",
                        )
                    )

                # 检查隐藏的可点击元素
                if config.get("clickable", False) and config.get("visibility") == "gone":
                    findings.append(
                        TapjackingFinding(
                            finding_type=TapjackingType.CLICKJACKING,
                            component=component,
                            description=f"隐藏但可点击的组件 {component}",
                            severity=Severity.MEDIUM,
                            remediation="避免设置隐藏但可点击的UI元素",
                        )
                    )

            # 检查字符串中是否有覆盖相关的代码
            overlay_keywords = ["overlay", "draw_overlay", "transparent", "popup"]
            for s in strings:
                if any(keyword in s.lower() for keyword in overlay_keywords):
                    if "clickjacking" not in str(findings):
                        logger.debug(f"检测到潜在的覆盖相关字符串: {s}")

        except Exception as e:
            logger.warning(f"检测点击劫持向量失败: {e}")

        return findings

    def analyze_webview_config(
        self, webview_configs: List[Dict[str, Any]]
    ) -> List[TapjackingFinding]:
        """
        分析WebView覆盖攻击配置

        Args:
            webview_configs: WebView配置列表

        Returns:
            发现列表
        """
        findings = []

        try:
            if not webview_configs:
                return findings

            for config in webview_configs:
                component = config.get("component", "Unknown WebView")

                # 检查JavaScript是否启用
                if config.get("javascript_enabled", False):
                    # 检查是否有removeJavascriptInterface设置
                    interfaces = config.get("javascript_interfaces", [])
                    if interfaces:
                        findings.append(
                            TapjackingFinding(
                                finding_type=TapjackingType.WEBVIEW_OVERLAY,
                                component=component,
                                description=f"WebView {component} 启用JavaScript并暴露接口: {interfaces}",
                                severity=Severity.HIGH,
                                remediation="移除不必要的JavaScript接口或禁用JavaScript",
                            )
                        )

                # 检查混合内容设置
                if config.get("mixed_content_mode") == "MIXED_CONTENT_ALWAYS_ALLOW":
                    findings.append(
                        TapjackingFinding(
                            finding_type=TapjackingType.WEBVIEW_OVERLAY,
                            component=component,
                            description=f"WebView {component} 允许混合内容（HTTP在HTTPS上）",
                            severity=Severity.MEDIUM,
                            remediation="设置 setMixedContentMode(MIXED_CONTENT_NEVER_ALLOW)",
                        )
                    )

        except Exception as e:
            logger.warning(f"分析WebView配置失败: {e}")

        return findings

    def calculate_risk_score(self, findings: List[TapjackingFinding]) -> float:
        """
        计算整体风险评分 (0-100)

        Args:
            findings: 发现列表

        Returns:
            风险评分
        """
        if not findings:
            return 0.0

        severity_weights = {
            Severity.CRITICAL: 40,
            Severity.HIGH: 25,
            Severity.MEDIUM: 10,
            Severity.LOW: 5,
            Severity.INFO: 1,
        }

        total_score = 0.0
        for finding in findings:
            total_score += severity_weights.get(finding.severity, 5)

        return min(total_score, 100.0)

    def _generate_recommendations(self, findings: List[TapjackingFinding]) -> List[str]:
        """
        生成修复建议

        Args:
            findings: 发现列表

        Returns:
            建议列表
        """
        recommendations = set()

        if not findings:
            return []

        for finding in findings:
            recommendations.add(finding.remediation)

        # 添加通用建议
        if any(f.finding_type == TapjackingType.OVERLAY_PERMISSION for f in findings):
            recommendations.add("监控并限制使用SYSTEM_ALERT_WINDOW权限的应用")

        if any(f.finding_type == TapjackingType.MISSING_FILTER_TOUCHES for f in findings):
            recommendations.add("为所有敏感Activity启用filterTouchesWhenObscured保护")

        if any(f.finding_type == TapjackingType.WEBVIEW_OVERLAY for f in findings):
            recommendations.add("定期审查WebView配置和JavaScript接口的安全性")

        return list(recommendations)
