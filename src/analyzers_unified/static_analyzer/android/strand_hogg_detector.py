#!/usr/bin/env python3

"""
StrandHogg漏洞检测器
检测Android应用中的任务劫持漏洞（StrandHogg 1.0和2.0）

参考：
- CVE-2019-9029 (StrandHogg 1.0)
- CVE-2020-0096 (StrandHogg 2.0)
"""

import logging
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


logger = logging.getLogger(__name__)


class StrandHoggDetector:
    """StrandHogg漏洞检测器"""

    def __init__(self) -> None:
        """初始化检测器"""
        self.vulnerabilities = []
        self.warnings = []

        # 危险的launchMode配置
        self.dangerous_launch_modes = ["singleTask", "singleInstance"]

        # 危险的taskAffinity配置模式
        self.dangerous_task_affinity_patterns = [
            "",  # 空taskAffinity
            " ",  # 只有空格
        ]

    def detect(self, manifest_path: Path) -> Dict[str, Any]:
        """
        检测AndroidManifest.xml中的StrandHogg漏洞

        Args:
            manifest_path: AndroidManifest.xml文件路径

        Returns:
            检测结果字典
        """
        if not manifest_path.exists():
            return {
                "error": f"Manifest文件不存在: {manifest_path}",
                "vulnerabilities": [],
                "warnings": [],
            }

        try:
            # 解析XML
            tree = ET.parse(manifest_path)
            root = tree.getroot()

            # 获取应用包名
            package_name = root.get("package", "unknown")

            # 检测StrandHogg 1.0漏洞
            self._detect_strandhogg_1_0(root, package_name)

            # 检测StrandHogg 2.0漏洞
            self._detect_strandhogg_2_0(root, package_name)

            # 检测其他相关配置问题
            self._detect_task_affinity_issues(root)
            self._detect_task_reparenting_issues(root)

            return {
                "package_name": package_name,
                "vulnerabilities": self.vulnerabilities,
                "warnings": self.warnings,
                "vulnerable": len(self.vulnerabilities) > 0,
                "risk_level": self._calculate_risk_level(),
            }

        except Exception as e:
            logger.error(f"解析Manifest文件失败: {e}")
            return {"error": str(e), "vulnerabilities": [], "warnings": []}

    def _detect_strandhogg_1_0(self, root: ET.Element, package_name: str) -> None:
        """检测StrandHogg 1.0漏洞"""
        # 查找所有Activity
        for activity in root.findall(".//activity"):
            activity_name = activity.get("{http://schemas.android.com/apk/res/android}name", "")

            # 检查taskAffinity
            task_affinity = activity.get(
                "{http://schemas.android.com/apk/res/android}taskAffinity", None
            )

            # 检查launchMode
            launch_mode = activity.get(
                "{http://schemas.android.com/apk/res/android}launchMode", "standard"
            )

            # 检查allowTaskReparenting
            allow_reparenting = (
                activity.get(
                    "{http://schemas.android.com/apk/res/android}allowTaskReparenting", "false"
                ).lower()
                == "true"
            )

            # StrandHogg 1.0漏洞条件
            if task_affinity is not None and task_affinity != package_name:
                # 不同的taskAffinity可能被利用
                if launch_mode in self.dangerous_launch_modes:
                    self.vulnerabilities.append(
                        {
                            "type": "StrandHogg_1.0",
                            "severity": "critical",
                            "activity": activity_name,
                            "issue": "危险的taskAffinity和launchMode组合",
                            "details": {
                                "taskAffinity": task_affinity,
                                "launchMode": launch_mode,
                                "allowTaskReparenting": allow_reparenting,
                            },
                            "recommendation": "移除taskAffinity或使用标准launchMode",
                        }
                    )
                elif allow_reparenting:
                    self.vulnerabilities.append(
                        {
                            "type": "StrandHogg_1.0",
                            "severity": "high",
                            "activity": activity_name,
                            "issue": "allowTaskReparenting启用且taskAffinity不同",
                            "details": {
                                "taskAffinity": task_affinity,
                                "allowTaskReparenting": True,
                            },
                            "recommendation": "设置allowTaskReparenting为false",
                        }
                    )

            # 检查空taskAffinity
            if task_affinity in self.dangerous_task_affinity_patterns:
                self.vulnerabilities.append(
                    {
                        "type": "StrandHogg_1.0",
                        "severity": "high",
                        "activity": activity_name,
                        "issue": "空的taskAffinity可能被恶意应用利用",
                        "details": {"taskAffinity": task_affinity or "(empty)"},
                        "recommendation": "设置明确的taskAffinity或移除该属性",
                    }
                )

    def _detect_strandhogg_2_0(self, root: ET.Element, package_name: str) -> None:
        """检测StrandHogg 2.0漏洞"""
        # StrandHogg 2.0主要涉及隐式Intent和exported组件
        for activity in root.findall(".//activity"):
            activity_name = activity.get("{http://schemas.android.com/apk/res/android}name", "")
            exported = activity.get("{http://schemas.android.com/apk/res/android}exported", None)

            # 检查是否有intent-filter
            intent_filters = activity.findall(".//intent-filter")
            has_intent_filter = len(intent_filters) > 0

            # 如果有intent-filter但没有明确设置exported
            if has_intent_filter and exported is None:
                self.warnings.append(
                    {
                        "type": "StrandHogg_2.0_Risk",
                        "severity": "medium",
                        "activity": activity_name,
                        "issue": "Activity有intent-filter但未明确设置exported属性",
                        "recommendation": "明确设置android:exported属性",
                    }
                )

            # 检查危险的intent-filter配置
            for intent_filter in intent_filters:
                actions = intent_filter.findall(".//action")
                categories = intent_filter.findall(".//category")

                # 检查是否同时有MAIN和LAUNCHER
                has_main = any(
                    action.get("{http://schemas.android.com/apk/res/android}name")
                    == "android.intent.action.MAIN"
                    for action in actions
                )
                has_launcher = any(
                    category.get("{http://schemas.android.com/apk/res/android}name")
                    == "android.intent.category.LAUNCHER"
                    for category in categories
                )

                # 检查其他可被劫持的action
                dangerous_actions = [
                    "android.intent.action.VIEW",
                    "android.intent.action.SEND",
                    "android.intent.action.SENDTO",
                    "android.intent.action.PICK",
                ]

                for action in actions:
                    action_name = action.get("{http://schemas.android.com/apk/res/android}name", "")
                    if action_name in dangerous_actions and exported != "false":
                        self.warnings.append(
                            {
                                "type": "StrandHogg_2.0_Risk",
                                "severity": "medium",
                                "activity": activity_name,
                                "issue": f"Activity处理可劫持的action: {action_name}",
                                "recommendation": "考虑限制该Activity的访问权限",
                            }
                        )

    def _detect_task_affinity_issues(self, root: ET.Element) -> None:
        """检测taskAffinity相关问题"""
        # 检查Application级别的taskAffinity
        application = root.find(".//application")
        if application is not None:
            app_task_affinity = application.get(
                "{http://schemas.android.com/apk/res/android}taskAffinity", None
            )

            if app_task_affinity in self.dangerous_task_affinity_patterns:
                self.vulnerabilities.append(
                    {
                        "type": "TaskAffinity_Issue",
                        "severity": "high",
                        "component": "application",
                        "issue": "Application级别设置了空的taskAffinity",
                        "recommendation": "移除Application的taskAffinity属性",
                    }
                )

    def _detect_task_reparenting_issues(self, root: ET.Element) -> None:
        """检测allowTaskReparenting相关问题"""
        # 检查Application级别的allowTaskReparenting
        application = root.find(".//application")
        if application is not None:
            app_allow_reparenting = (
                application.get(
                    "{http://schemas.android.com/apk/res/android}allowTaskReparenting", "false"
                ).lower()
                == "true"
            )

            if app_allow_reparenting:
                self.warnings.append(
                    {
                        "type": "TaskReparenting_Issue",
                        "severity": "medium",
                        "component": "application",
                        "issue": "Application级别启用了allowTaskReparenting",
                        "recommendation": "考虑在Application级别禁用allowTaskReparenting",
                    }
                )

    def _calculate_risk_level(self) -> str:
        """计算总体风险级别"""
        if any(v.get("severity") == "critical" for v in self.vulnerabilities):
            return "critical"
        if any(v.get("severity") == "high" for v in self.vulnerabilities):
            return "high"
        if self.vulnerabilities:
            return "medium"
        if self.warnings:
            return "low"
        return "safe"

    def generate_report(self) -> str:
        """生成检测报告"""
        report = ["=== StrandHogg漏洞检测报告 ===\n"]

        if self.vulnerabilities:
            report.append(f"发现 {len(self.vulnerabilities)} 个漏洞:\n")
            for vuln in self.vulnerabilities:
                report.append(f"- [{vuln['severity'].upper()}] {vuln['type']}: {vuln['issue']}")
                if "activity" in vuln:
                    report.append(f"  Activity: {vuln['activity']}")
                if "details" in vuln:
                    report.append(f"  详情: {vuln['details']}")
                report.append(f"  建议: {vuln['recommendation']}\n")

        if self.warnings:
            report.append(f"\n发现 {len(self.warnings)} 个警告:\n")
            for warn in self.warnings:
                report.append(f"- [{warn['severity'].upper()}] {warn['type']}: {warn['issue']}")
                if "activity" in warn:
                    report.append(f"  Activity: {warn['activity']}")
                report.append(f"  建议: {warn['recommendation']}\n")

        if not self.vulnerabilities and not self.warnings:
            report.append("✅ 未发现StrandHogg相关漏洞\n")

        return "\n".join(report)


# 集成到现有安全规则的辅助函数
def check_strandhogg_vulnerabilities(manifest_path: Union[str, Path]) -> Dict[str, Any]:
    """
    检查StrandHogg漏洞的便捷函数

    Args:
        manifest_path: AndroidManifest.xml路径

    Returns:
        检测结果
    """
    detector = StrandHoggDetector()
    return detector.detect(Path(manifest_path))


if __name__ == "__main__":
    # 测试代码
    import sys

    if len(sys.argv) > 1:
        manifest_path = Path(sys.argv[1])
        detector = StrandHoggDetector()
        result = detector.detect(manifest_path)

        print(detector.generate_report())
        print(f"\n风险级别: {result['risk_level']}")
    else:
        print("用法: python strand_hogg_detector.py <AndroidManifest.xml>")
