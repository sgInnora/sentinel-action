#!/usr/bin/env python3

"""
任务劫持检测器 - MobSF 2024新特性
检测StrandHogg 1.0/2.0任务劫持漏洞
"""

import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET


logger = logging.getLogger(__name__)


class TaskHijackingDetector:
    """任务劫持检测器"""

    def __init__(self, apk_path: Optional[str] = None) -> None:
        """初始化检测器"""
        self.apk_path = apk_path
        self.vulnerabilities = []
        self.manifest_data = None

        # StrandHogg 1.0 检测规则
        self.strandhoff_1_patterns = {
            "exported_activities": {
                "description": "Exported activities without proper intent filters",
                "severity": "HIGH",
                "cwe": "CWE-284",
            },
            "task_affinity_abuse": {
                "description": "Task affinity manipulation for hijacking",
                "severity": "CRITICAL",
                "cwe": "CWE-273",
            },
            "launch_mode_abuse": {
                "description": "LaunchMode exploitation for task hijacking",
                "severity": "HIGH",
                "cwe": "CWE-284",
            },
        }

        # StrandHogg 2.0 检测规则
        self.strandhoff_2_patterns = {
            "evil_twin_activities": {
                "description": "Evil twin activities mimicking legitimate apps",
                "severity": "CRITICAL",
                "cwe": "CWE-346",
            },
            "intent_spoofing": {
                "description": "Intent spoofing for activity hijacking",
                "severity": "HIGH",
                "cwe": "CWE-346",
            },
            "ui_redressing": {
                "description": "UI redressing and overlay attacks",
                "severity": "MEDIUM",
                "cwe": "CWE-1021",
            },
        }

        # 高风险应用类别
        self.high_risk_categories = [
            "android.intent.category.LAUNCHER",
            "android.intent.category.DEFAULT",
            "android.intent.category.BROWSABLE",
        ]

        # 可疑的intent action模式
        self.suspicious_actions = [
            "android.intent.action.MAIN",
            "android.intent.action.VIEW",
            "android.intent.action.SEND",
            "android.intent.action.WEB_SEARCH",
        ]

    def detect_strandhoff_vulnerabilities(self, manifest_xml: str) -> Dict[str, Any]:
        """
        检测StrandHogg漏洞

        Args:
            manifest_xml: AndroidManifest.xml内容

        Returns:
            检测结果
        """
        results = {
            "strandhoff_1_detected": False,
            "strandhoff_2_detected": False,
            "vulnerabilities": [],
            "risk_score": 0,
            "recommendations": [],
        }

        try:
            root = ET.fromstring(manifest_xml)
            self.manifest_data = root

            # 检测StrandHogg 1.0
            strandhoff_1_results = self._detect_strandhoff_1(root)
            results["strandhoff_1_detected"] = len(strandhoff_1_results) > 0
            results["vulnerabilities"].extend(strandhoff_1_results)

            # 检测StrandHogg 2.0
            strandhoff_2_results = self._detect_strandhoff_2(root)
            results["strandhoff_2_detected"] = len(strandhoff_2_results) > 0
            results["vulnerabilities"].extend(strandhoff_2_results)

            # 计算风险评分
            results["risk_score"] = self._calculate_risk_score(results["vulnerabilities"])

            # 生成修复建议
            results["recommendations"] = self._generate_recommendations(results["vulnerabilities"])

        except ET.ParseError as e:
            logger.error(f"解析AndroidManifest.xml失败: {e}")
            results["error"] = str(e)
        except Exception as e:
            logger.error(f"任务劫持检测失败: {e}")
            results["error"] = str(e)

        return results

    def _detect_strandhoff_1(self, root: ET.Element) -> List[Dict[str, Any]]:
        """检测StrandHogg 1.0漏洞"""
        vulnerabilities = []

        # 查找所有activity
        activities = root.findall(".//activity")

        for activity in activities:
            activity_name = activity.get(
                "{http://schemas.android.com/apk/res/android}name", "Unknown"
            )

            # 检查导出的activity
            exported = activity.get("{http://schemas.android.com/apk/res/android}exported")
            if exported == "true":
                # 检查intent filters
                intent_filters = activity.findall("intent-filter")
                if intent_filters:
                    vuln = self._analyze_exported_activity(activity_name, intent_filters)
                    if vuln:
                        vulnerabilities.extend(vuln)

            # 检查taskAffinity滥用
            task_affinity = activity.get("{http://schemas.android.com/apk/res/android}taskAffinity")
            if task_affinity:
                vuln = self._analyze_task_affinity(activity_name, task_affinity)
                if vuln:
                    vulnerabilities.append(vuln)

            # 检查launchMode滥用
            launch_mode = activity.get("{http://schemas.android.com/apk/res/android}launchMode")
            if launch_mode:
                vuln = self._analyze_launch_mode(activity_name, launch_mode)
                if vuln:
                    vulnerabilities.append(vuln)

        return vulnerabilities

    def _detect_strandhoff_2(self, root: ET.Element) -> List[Dict[str, Any]]:
        """检测StrandHogg 2.0漏洞"""
        vulnerabilities = []

        # 检查Evil Twin Activities
        evil_twin_vulns = self._detect_evil_twin_activities(root)
        vulnerabilities.extend(evil_twin_vulns)

        # 检查Intent欺骗
        intent_spoofing_vulns = self._detect_intent_spoofing(root)
        vulnerabilities.extend(intent_spoofing_vulns)

        # 检查UI重绘攻击
        ui_redressing_vulns = self._detect_ui_redressing(root)
        vulnerabilities.extend(ui_redressing_vulns)

        return vulnerabilities

    def _analyze_exported_activity(
        self, activity_name: str, intent_filters: List[ET.Element]
    ) -> List[Dict[str, Any]]:
        """分析导出activity的风险"""
        vulnerabilities = []

        for intent_filter in intent_filters:
            # 检查actions
            actions = intent_filter.findall("action")
            categories = intent_filter.findall("category")

            suspicious_action_found = False
            high_risk_category_found = False

            for action in actions:
                action_name = action.get("{http://schemas.android.com/apk/res/android}name")
                if action_name in self.suspicious_actions:
                    suspicious_action_found = True
                    break

            for category in categories:
                category_name = category.get("{http://schemas.android.com/apk/res/android}name")
                if category_name in self.high_risk_categories:
                    high_risk_category_found = True
                    break

            if suspicious_action_found and high_risk_category_found:
                vulnerabilities.append(
                    {
                        "type": "strandhoff_1_exported_activity",
                        "activity": activity_name,
                        "description": self.strandhoff_1_patterns["exported_activities"][
                            "description"
                        ],
                        "severity": self.strandhoff_1_patterns["exported_activities"]["severity"],
                        "cwe": self.strandhoff_1_patterns["exported_activities"]["cwe"],
                        "details": f"Exported activity {activity_name} has suspicious intent filters",
                    }
                )

        return vulnerabilities

    def _analyze_task_affinity(
        self, activity_name: str, task_affinity: str
    ) -> Optional[Dict[str, Any]]:
        """分析taskAffinity滥用"""
        # 检查是否使用了可疑的taskAffinity
        if task_affinity and task_affinity != "":
            # 空字符串或不寻常的taskAffinity可能被滥用
            if task_affinity == "" or len(task_affinity.split(".")) < 2:
                return {
                    "type": "strandhoff_1_task_affinity",
                    "activity": activity_name,
                    "description": self.strandhoff_1_patterns["task_affinity_abuse"]["description"],
                    "severity": self.strandhoff_1_patterns["task_affinity_abuse"]["severity"],
                    "cwe": self.strandhoff_1_patterns["task_affinity_abuse"]["cwe"],
                    "details": f'Suspicious taskAffinity "{task_affinity}" in {activity_name}',
                }
        return None

    def _analyze_launch_mode(
        self, activity_name: str, launch_mode: str
    ) -> Optional[Dict[str, Any]]:
        """分析launchMode滥用"""
        # singleTask和singleInstance可能被滥用进行任务劫持
        if launch_mode in ["singleTask", "singleInstance"]:
            return {
                "type": "strandhoff_1_launch_mode",
                "activity": activity_name,
                "description": self.strandhoff_1_patterns["launch_mode_abuse"]["description"],
                "severity": self.strandhoff_1_patterns["launch_mode_abuse"]["severity"],
                "cwe": self.strandhoff_1_patterns["launch_mode_abuse"]["cwe"],
                "details": f'Potentially exploitable launchMode "{launch_mode}" in {activity_name}',
            }
        return None

    def _detect_evil_twin_activities(self, root: ET.Element) -> List[Dict[str, Any]]:
        """检测Evil Twin Activities"""
        vulnerabilities = []

        activities = root.findall(".//activity")
        package_name = root.get("package", "")

        for activity in activities:
            activity_name = activity.get("{http://schemas.android.com/apk/res/android}name", "")

            # 检查是否模仿系统应用或知名应用
            if self._is_mimicking_system_app(activity_name, package_name):
                vulnerabilities.append(
                    {
                        "type": "strandhoff_2_evil_twin",
                        "activity": activity_name,
                        "description": self.strandhoff_2_patterns["evil_twin_activities"][
                            "description"
                        ],
                        "severity": self.strandhoff_2_patterns["evil_twin_activities"]["severity"],
                        "cwe": self.strandhoff_2_patterns["evil_twin_activities"]["cwe"],
                        "details": f"Activity {activity_name} may be mimicking a legitimate app",
                    }
                )

        return vulnerabilities

    def _detect_intent_spoofing(self, root: ET.Element) -> List[Dict[str, Any]]:
        """检测Intent欺骗"""
        vulnerabilities = []

        activities = root.findall(".//activity")

        for activity in activities:
            activity_name = activity.get("{http://schemas.android.com/apk/res/android}name", "")
            intent_filters = activity.findall("intent-filter")

            for intent_filter in intent_filters:
                if self._has_suspicious_intent_pattern(intent_filter):
                    vulnerabilities.append(
                        {
                            "type": "strandhoff_2_intent_spoofing",
                            "activity": activity_name,
                            "description": self.strandhoff_2_patterns["intent_spoofing"][
                                "description"
                            ],
                            "severity": self.strandhoff_2_patterns["intent_spoofing"]["severity"],
                            "cwe": self.strandhoff_2_patterns["intent_spoofing"]["cwe"],
                            "details": f"Suspicious intent filter pattern in {activity_name}",
                        }
                    )

        return vulnerabilities

    def _detect_ui_redressing(self, root: ET.Element) -> List[Dict[str, Any]]:
        """检测UI重绘攻击"""
        vulnerabilities = []

        # 检查SYSTEM_ALERT_WINDOW权限
        uses_permissions = root.findall("uses-permission")
        has_overlay_permission = False

        for permission in uses_permissions:
            perm_name = permission.get("{http://schemas.android.com/apk/res/android}name")
            if perm_name == "android.permission.SYSTEM_ALERT_WINDOW":
                has_overlay_permission = True
                break

        if has_overlay_permission:
            vulnerabilities.append(
                {
                    "type": "strandhoff_2_ui_redressing",
                    "description": self.strandhoff_2_patterns["ui_redressing"]["description"],
                    "severity": self.strandhoff_2_patterns["ui_redressing"]["severity"],
                    "cwe": self.strandhoff_2_patterns["ui_redressing"]["cwe"],
                    "details": "App has SYSTEM_ALERT_WINDOW permission which can be used for overlay attacks",
                }
            )

        return vulnerabilities

    def _is_mimicking_system_app(self, activity_name: str, package_name: str) -> bool:
        """检查是否模仿系统应用"""
        # 常见的系统应用模仿模式
        system_patterns = [
            "settings",
            "launcher",
            "home",
            "contacts",
            "phone",
            "messages",
            "gallery",
            "camera",
            "browser",
            "market",
            "store",
            "gmail",
            "maps",
            "youtube",
            "facebook",
        ]

        activity_lower = activity_name.lower()
        package_lower = package_name.lower()

        for pattern in system_patterns:
            if pattern in activity_lower or pattern in package_lower:
                # 进一步检查是否真的是系统应用
                if not (
                    package_name.startswith("com.android.")
                    or package_name.startswith("com.google.")
                    or package_name.startswith("com.samsung.")
                ):
                    return True

        return False

    def _has_suspicious_intent_pattern(self, intent_filter: ET.Element) -> bool:
        """检查是否有可疑的intent模式"""
        actions = intent_filter.findall("action")
        categories = intent_filter.findall("category")
        data_elements = intent_filter.findall("data")

        # 检查是否试图拦截敏感intent
        for action in actions:
            action_name = action.get("{http://schemas.android.com/apk/res/android}name")
            if action_name in ["android.intent.action.VIEW", "android.intent.action.SEND"]:
                # 检查是否有广泛的data匹配
                for data in data_elements:
                    scheme = data.get("{http://schemas.android.com/apk/res/android}scheme")
                    host = data.get("{http://schemas.android.com/apk/res/android}host")
                    if scheme in ["http", "https"] and (not host or host == "*"):
                        return True

        return False

    def _calculate_risk_score(self, vulnerabilities: List[Dict[str, Any]]) -> int:
        """计算风险评分"""
        score = 0
        severity_weights = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 5}

        for vuln in vulnerabilities:
            severity = vuln.get("severity", "LOW")
            score += severity_weights.get(severity, 5)

        return min(score, 100)  # 最大100分

    def _generate_recommendations(self, vulnerabilities: List[Dict[str, Any]]) -> List[str]:
        """生成修复建议"""
        recommendations = []

        vuln_types = set(vuln["type"] for vuln in vulnerabilities)

        if any("strandhoff_1" in vtype for vtype in vuln_types):
            recommendations.extend(
                [
                    "避免导出不必要的Activity组件",
                    "为导出的Activity添加适当的权限检查",
                    "谨慎使用taskAffinity和launchMode属性",
                    "限制intent-filter的范围，避免过于宽泛的匹配",
                ]
            )

        if any("strandhoff_2" in vtype for vtype in vuln_types):
            recommendations.extend(
                [
                    "避免模仿知名应用的包名和Activity名称",
                    "限制SYSTEM_ALERT_WINDOW权限的使用",
                    "实施用户交互确认机制",
                    "添加应用签名验证",
                ]
            )

        if not recommendations:
            recommendations.append("当前未发现任务劫持漏洞")

        return recommendations

    def get_detection_report(self) -> Dict[str, Any]:
        """获取检测报告"""
        return {
            "detector": "TaskHijackingDetector",
            "version": "1.0.0",
            "supported_attacks": [
                "StrandHogg 1.0",
                "StrandHogg 2.0",
                "Task Hijacking",
                "Intent Spoofing",
                "UI Redressing",
            ],
            "cwe_coverage": [
                "CWE-284 (Improper Access Control)",
                "CWE-273 (Improper Check for Dropped Privileges)",
                "CWE-346 (Origin Validation Error)",
                "CWE-1021 (Improper Restriction of Rendered UI Layers)",
            ],
        }
