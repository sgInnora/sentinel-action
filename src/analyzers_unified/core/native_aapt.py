#!/usr/bin/env python3

"""
原生AAPT封装器
从MobSF移植AAPT功能，实现原生集成
"""

import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from .tool_manager import tool_manager


class NativeAAPT:
    """原生AAPT封装器 - 从MobSF移植"""

    def __init__(self, apk_path: str) -> None:
        """初始化AAPT分析器"""
        self.logger = logging.getLogger(__name__)
        self.apk_path = Path(apk_path)

        if not self.apk_path.exists():
            raise FileNotFoundError(f"APK file not found: {apk_path}")

        # 获取工具路径
        self.aapt2_path = tool_manager.find_aapt("aapt2")
        self.aapt_path = tool_manager.find_aapt("aapt")

        if not (self.aapt2_path and self.aapt_path):
            raise FileNotFoundError("aapt and aapt2 not found. Please install Android SDK.")

        # 初始化数据结构
        self.data = {
            "permissions": [],
            "uses_features": {},
            "package": None,
            "application_label": None,
            "application_icon": None,
            "launchable_activity": None,
            "min_sdk_version": None,
            "target_sdk_version": None,
        }

    def _execute_command(self, args: List[str], timeout: int = 60) -> Optional[str]:
        """执行AAPT命令"""
        result = tool_manager.execute_command(args, timeout=timeout)

        if result["success"]:
            return result["stdout"]
        self.logger.warning(f"AAPT command failed: {result['stderr']}")
        return None

    def _get_strings(self, output: str) -> List[str]:
        """从AAPT输出中提取字符串"""
        # 匹配字符串，忽略路径（不包含斜杠的字符串）
        pattern = r"String #[\d]+ : ([^\/\n]+)"
        matches = re.findall(pattern, output)
        # 去除空白并返回提取的字符串
        return [match.strip() for match in matches if match.strip()]

    def _parse_badging(self, output: str) -> Dict[str, Any]:
        """解析AAPT badging输出 - 从MobSF移植"""
        # 匹配包信息
        package_match = re.search(r"package: name=\'([\w\.]+)\'", output)
        if package_match:
            self.data["package"] = package_match.group(1)

        # 匹配权限
        permissions = re.findall(r"uses-permission: name=\'([\w\.]+)\'", output)
        if permissions:
            self.data["permissions"] = permissions

        # 匹配minSdkVersion
        min_sdk_match = re.search(r"minSdkVersion:\'(\d+)\'", output)
        if min_sdk_match:
            self.data["min_sdk_version"] = min_sdk_match.group(1)

        # 匹配targetSdkVersion
        target_sdk_match = re.search(r"targetSdkVersion:\'(\d+)\'", output)
        if target_sdk_match:
            self.data["target_sdk_version"] = target_sdk_match.group(1)

        # 匹配应用标签
        label_match = re.search(r"application-label(?:-[\w\-]+)?:\'([^\']+)\'", output)
        if label_match:
            self.data["application_label"] = label_match.group(1)

        # 匹配应用图标
        icon_match = re.search(r"application:.*icon=\'([^\']+)\'", output)
        if icon_match:
            self.data["application_icon"] = icon_match.group(1)

        # 匹配启动Activity
        activity_match = re.search(r"launchable-activity: name=\'([\w\.]+)\'", output)
        if activity_match:
            self.data["launchable_activity"] = activity_match.group(1)

        # 匹配使用的特性
        features = {}
        feature_matches = re.findall(
            (
                r"(uses-feature(?:-not-required)?|uses-implied-feature): "
                r"name=\'([\w\.]+)\'(?: reason=\'([^\']+)\')?"
            ),
            output,
        )
        for feature_type, feature_name, reason in feature_matches:
            features[feature_name] = {
                "type": feature_type,
                "reason": reason if reason else "No reason provided",
            }
        self.data["uses_features"] = features

        return self.data

    def get_apk_files(self) -> List[str]:
        """列出APK中的所有文件"""
        output = self._execute_command([self.aapt_path, "list", str(self.apk_path)])
        if output:
            return [line.strip() for line in output.splitlines() if line.strip()]
        return []

    def get_apk_strings(self) -> List[str]:
        """从APK中提取字符串"""
        output = self._execute_command([self.aapt2_path, "dump", "strings", str(self.apk_path)])
        if output:
            return self._get_strings(output)
        return []

    def get_apk_features(self) -> Dict[str, Any]:
        """提取APK特性"""
        output = self._execute_command([self.aapt2_path, "dump", "badging", str(self.apk_path)])
        if output:
            return self._parse_badging(output)
        return self.data

    def get_permissions(self) -> List[str]:
        """获取权限列表"""
        if not self.data.get("permissions"):
            self.get_apk_features()
        return self.data.get("permissions", [])

    def get_package_info(self) -> Dict[str, Any]:
        """获取包信息"""
        if not self.data.get("package"):
            self.get_apk_features()

        return {
            "package": self.data.get("package"),
            "application_label": self.data.get("application_label"),
            "min_sdk_version": self.data.get("min_sdk_version"),
            "target_sdk_version": self.data.get("target_sdk_version"),
            "launchable_activity": self.data.get("launchable_activity"),
            "application_icon": self.data.get("application_icon"),
        }

    def get_manifest_xml(self) -> Optional[str]:
        """获取AndroidManifest.xml内容（二进制格式）"""
        output = self._execute_command(
            [self.aapt2_path, "dump", "xmltree", str(self.apk_path), "AndroidManifest.xml"]
        )
        return output

    def get_resources_info(self) -> Dict[str, Any]:
        """获取资源信息"""
        resources_info = {"strings": [], "layouts": [], "drawables": [], "values": []}

        # 获取文件列表
        files = self.get_apk_files()

        for file_path in files:
            if file_path.startswith("res/"):
                if file_path.startswith("res/layout/"):
                    resources_info["layouts"].append(file_path)
                elif file_path.startswith("res/drawable/"):
                    resources_info["drawables"].append(file_path)
                elif file_path.startswith("res/values/"):
                    resources_info["values"].append(file_path)

        # 获取字符串资源
        resources_info["strings"] = self.get_apk_strings()

        return resources_info

    def analyze_comprehensive(self) -> Dict[str, Any]:
        """综合分析APK"""
        try:
            # 获取基本特性
            features = self.get_apk_features()

            # 获取文件列表
            files = self.get_apk_files()

            # 获取字符串
            strings = self.get_apk_strings()

            # 获取资源信息
            resources = self.get_resources_info()

            # 获取Manifest XML
            manifest_xml = self.get_manifest_xml()

            return {
                "success": True,
                "apk_path": str(self.apk_path),
                "basic_info": features,
                "files": files,
                "strings": strings,
                "resources": resources,
                "manifest_xml": manifest_xml,
                "tool_info": {"aapt_path": self.aapt_path, "aapt2_path": self.aapt2_path},
            }

        except Exception as e:
            self.logger.error(f"Comprehensive analysis failed: {e}")
            return {"success": False, "error": str(e), "apk_path": str(self.apk_path)}

    def validate_apk(self) -> Dict[str, Any]:
        """验证APK文件完整性"""
        validation_result = {
            "is_valid": False,
            "has_manifest": False,
            "has_classes_dex": False,
            "has_resources": False,
            "file_count": 0,
            "issues": [],
        }

        try:
            files = self.get_apk_files()
            validation_result["file_count"] = len(files)

            # 检查必需文件
            if "AndroidManifest.xml" in files:
                validation_result["has_manifest"] = True
            else:
                validation_result["issues"].append("Missing AndroidManifest.xml")

            # 检查DEX文件
            dex_files = [f for f in files if f.endswith(".dex")]
            if dex_files:
                validation_result["has_classes_dex"] = True
            else:
                validation_result["issues"].append("No DEX files found")

            # 检查资源文件
            resource_files = [f for f in files if f.startswith("res/")]
            if resource_files:
                validation_result["has_resources"] = True
            else:
                validation_result["issues"].append("No resource files found")

            # 检查基本信息是否能提取
            features = self.get_apk_features()
            if features.get("package"):
                validation_result["has_package_info"] = True
            else:
                validation_result["issues"].append("Cannot extract package information")

            # 总体验证
            validation_result["is_valid"] = (
                validation_result["has_manifest"]
                and validation_result["has_classes_dex"]
                and validation_result["file_count"] > 0
            )

        except Exception as e:
            validation_result["issues"].append(f"Validation error: {e!s}")

        return validation_result
