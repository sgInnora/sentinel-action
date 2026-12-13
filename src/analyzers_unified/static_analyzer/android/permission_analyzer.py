#!/usr/bin/env python3

"""
Android权限分析插件

此插件负责分析APK中的权限使用情况，识别高危权限、权限组合问题
以及潜在的过度权限申请。

作者: Claude
日期: 2025-04-05
"""

import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set


# 导入插件基类
try:
    from ..core.plugins.base_plugin import AnalysisPlugin
except ImportError:
    # 如果找不到插件基类，使用替代基类
    class AnalysisPlugin:
        """分析插件基类"""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass


logger = logging.getLogger("apk_analyzer.android_permissions")


class AndroidPermissionsPlugin(AnalysisPlugin):
    """Android权限分析插件

    分析APK中的权限使用情况，识别高危权限和安全隐患
    """

    def __init__(self) -> None:
        """初始化插件"""
        super().__init__(name="AndroidPermissionsPlugin", version="1.0.0", priority=20)
        self.description = "分析Android应用的权限使用情况，并识别潜在的安全问题"

        # 默认配置
        self.default_config = {
            "enabled": True,
            "scan_code_for_api_calls": True,
            "analyze_unused_permissions": True,
        }

        # 高危权限列表
        self.dangerous_permissions = {
            "android.permission.READ_PHONE_STATE": {
                "severity": "High",
                "description": "允许应用程序访问设备的电话功能。可能会泄露设备标识符和电话状态。",
            },
            "android.permission.ACCESS_FINE_LOCATION": {
                "severity": "High",
                "description": "允许应用程序访问精确位置信息。可能会泄露用户的位置数据。",
            },
            "android.permission.ACCESS_COARSE_LOCATION": {
                "severity": "Medium",
                "description": "允许应用程序访问大致位置信息。可能会泄露用户的大致位置数据。",
            },
            "android.permission.CAMERA": {
                "severity": "High",
                "description": "允许应用程序使用相机。可能会导致隐私侵犯。",
            },
            "android.permission.RECORD_AUDIO": {
                "severity": "High",
                "description": "允许应用程序录制音频。可能会导致隐私侵犯。",
            },
            "android.permission.READ_CONTACTS": {
                "severity": "High",
                "description": "允许应用程序读取用户的联系人数据。可能会泄露个人联系人信息。",
            },
            "android.permission.READ_SMS": {
                "severity": "Critical",
                "description": "允许应用程序读取短信内容。可能会泄露短信内容和验证码。",
            },
            "android.permission.SEND_SMS": {
                "severity": "Critical",
                "description": "允许应用程序发送短信。可能会导致意外的短信费用。",
            },
            "android.permission.CALL_PHONE": {
                "severity": "High",
                "description": "允许应用程序拨打电话。可能会导致意外的电话费用。",
            },
            "android.permission.READ_CALENDAR": {
                "severity": "Medium",
                "description": "允许应用程序读取用户的日历数据。可能会泄露个人日程安排。",
            },
            "android.permission.READ_EXTERNAL_STORAGE": {
                "severity": "Medium",
                "description": "允许应用程序读取外部存储器。可能会访问用户存储的敏感数据。",
            },
            "android.permission.WRITE_EXTERNAL_STORAGE": {
                "severity": "Medium",
                "description": "允许应用程序写入外部存储器。可能会修改或损坏用户数据。",
            },
            "android.permission.GET_ACCOUNTS": {
                "severity": "Medium",
                "description": "允许应用程序访问帐户列表。可能会泄露用户的账户信息。",
            },
            "android.permission.SYSTEM_ALERT_WINDOW": {
                "severity": "High",
                "description": "允许应用程序创建悬浮窗口。可能会导致界面覆盖和钓鱼攻击。",
            },
            "android.permission.WRITE_SETTINGS": {
                "severity": "High",
                "description": "允许应用程序修改系统设置。可能会导致系统配置被恶意修改。",
            },
            "android.permission.PACKAGE_USAGE_STATS": {
                "severity": "Medium",
                "description": "允许应用程序收集应用使用统计信息。可能会监控用户的应用使用行为。",
            },
            "android.permission.BIND_ACCESSIBILITY_SERVICE": {
                "severity": "Critical",
                "description": "允许应用程序绑定辅助功能服务。可能会监控用户的所有操作。",
            },
            "android.permission.PROCESS_OUTGOING_CALLS": {
                "severity": "High",
                "description": "允许应用程序处理拨出的电话。可能会监听或修改用户的拨号行为。",
            },
        }

        # 初始化结果字典
        self.results = {
            "permissions": [],
            "permission_summary": {},
            "dangerous_permissions": [],
            "permission_issues": [],
            "permission_usage": {
                "used_permissions": [],
                "unused_permissions": [],
                "potential_over_privileged": [],
            },
        }

    def configure(self, config: Dict[str, Any]) -> None:
        """配置插件

        Args:
            config: 插件配置参数
        """
        # 合并配置
        self.config = {**self.default_config, **config}

        # 如果配置中有自定义的高危权限列表，则更新
        if "dangerous_permissions" in self.config:
            custom_dangerous = self.config["dangerous_permissions"]
            if isinstance(custom_dangerous, dict):
                self.dangerous_permissions.update(custom_dangerous)

        # 检查插件启用状态
        self.enabled = self.config.get("enabled", True)

        logger.info(f"已配置Android权限分析插件，状态: {'启用' if self.enabled else '禁用'}")

    async def analyze(self, apk_path: str, context: Dict[str, Any]) -> Dict[str, Any]:
        """执行权限分析

        Args:
            apk_path: APK文件路径
            context: 分析上下文，包含共享数据和其他插件结果

        Returns:
            权限分析结果
        """
        logger.info("开始分析Android应用权限")

        # 初始化结果字典
        self.results = {
            "permissions": [],
            "permission_summary": {"dangerous": 0, "normal": 0, "signature": 0, "other": 0},
            "dangerous_permissions": [],
            "permission_issues": [],
            "permission_usage": {
                "used_permissions": [],
                "unused_permissions": [],
                "potential_over_privileged": [],
            },
        }

        # 从清单文件提取权限列表
        await self._extract_permissions_from_manifest(apk_path, context)

        # 从反编译代码中提取字符串中的权限
        if "decompiled_dir" in context:
            await self._extract_permissions_from_code(context["decompiled_dir"])

        # 从字符串列表中提取权限
        strings_data = self._get_strings_from_context(context)
        string_permissions = self._extract_permissions_from_strings(strings_data)

        # 合并所有来源的权限
        all_permissions = set(self.results["permissions"])
        all_permissions.update(string_permissions)
        self.results["permissions"] = list(all_permissions)

        # 计算权限类型统计
        self._calculate_permission_summary()

        # 分析高危权限
        dangerous = self._analyze_dangerous_permissions()
        self.results["dangerous_permissions"] = dangerous

        # 分析权限组合问题
        issues = self._analyze_permission_combinations()
        self.results["permission_issues"] = issues

        # 分析权限使用情况
        if self.config.get("scan_code_for_api_calls", True):
            functions_data = self._get_functions_from_context(context)
            perm_usage = self._analyze_permission_usage(functions_data)
            self.results["permission_usage"] = perm_usage

        logger.info(
            f"权限分析完成，发现 {len(self.results['permissions'])} 个权限，"
            f"{len(self.results['dangerous_permissions'])} 个高危权限"
        )

        return self.results

    async def _extract_permissions_from_manifest(
        self, apk_path: str, context: Dict[str, Any]
    ) -> None:
        """从AndroidManifest.xml中提取权限信息

        Args:
            apk_path: APK文件路径
            context: 分析上下文
        """
        # 检查上下文中是否存在已提取的清单文件信息
        manifest_data = None

        # 尝试从不同插件结果中找到清单数据
        for plugin_name, results in context.get("plugin_results", {}).items():
            if "manifest" in results:
                manifest_data = results["manifest"]
                logger.debug(f"从插件 {plugin_name} 获取到清单数据")
                break

        # 如果没有找到清单数据，尝试从上下文的临时数据中找
        if manifest_data is None and "manifest" in context.get("temp_data", {}):
            manifest_data = context["temp_data"]["manifest"]

        # 如果仍然没有找到，记录警告并返回
        if manifest_data is None:
            logger.warning("无法找到AndroidManifest.xml数据，跳过清单权限提取")
            return

        # 从清单中提取权限
        permissions = []

        # 处理uses-permission标签
        uses_permissions = manifest_data.get("uses-permissions", [])
        if isinstance(uses_permissions, list):
            for perm in uses_permissions:
                if isinstance(perm, dict) and "name" in perm:
                    perm_name = perm["name"]
                    perm_type = self._get_permission_type(perm_name)

                    permissions.append({"name": perm_name, "type": perm_type})

        # 将权限添加到结果中
        self.results["permissions"] = permissions
        logger.info(f"从清单中提取了 {len(permissions)} 个权限")

    async def _extract_permissions_from_code(self, decompiled_dir: str) -> None:
        """从反编译代码中提取权限信息

        Args:
            decompiled_dir: 反编译代码目录
        """
        if not os.path.exists(decompiled_dir):
            logger.warning(f"反编译目录不存在: {decompiled_dir}")
            return

        # 权限查找正则表达式
        permission_pattern = r'"?(android\.permission\.[A-Z_]+)"?'

        # 已找到的权限集合
        found_permissions = set()

        # 遍历Java/Smali文件
        for root, _, files in os.walk(decompiled_dir):
            for file_name in files:
                if file_name.endswith((".java", ".smali", ".kt")):
                    file_path = os.path.join(root, file_name)

                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read()

                            # 查找权限字符串
                            matches = re.findall(permission_pattern, content)
                            for match in matches:
                                found_permissions.add(match)
                    except Exception as e:
                        logger.debug(f"读取文件 {file_path} 时出错: {e!s}")

        # 如果找到了新权限，添加到结果中
        if found_permissions:
            current_perms = {p["name"] for p in self.results["permissions"]}

            for perm in found_permissions:
                if perm not in current_perms:
                    perm_type = self._get_permission_type(perm)
                    self.results["permissions"].append({"name": perm, "type": perm_type})

            logger.info(f"从代码中额外提取了 {len(found_permissions - current_perms)} 个权限")

    def _get_strings_from_context(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """从分析上下文中获取字符串列表

        Args:
            context: 分析上下文

        Returns:
            字符串列表
        """
        # 在插件结果中查找字符串数据
        for plugin_name, results in context.get("plugin_results", {}).items():
            if "strings" in results and isinstance(results["strings"], list):
                return results["strings"]

        # 在临时数据中查找
        if "strings" in context.get("temp_data", {}) and isinstance(
            context["temp_data"]["strings"], list
        ):
            return context["temp_data"]["strings"]

        # 没有找到，返回空列表
        return []

    def _get_functions_from_context(self, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """从分析上下文中获取函数列表

        Args:
            context: 分析上下文

        Returns:
            函数列表
        """
        # 在插件结果中查找函数数据
        for plugin_name, results in context.get("plugin_results", {}).items():
            if "functions" in results and isinstance(results["functions"], list):
                return results["functions"]

        # 在临时数据中查找
        if "functions" in context.get("temp_data", {}) and isinstance(
            context["temp_data"]["functions"], list
        ):
            return context["temp_data"]["functions"]

        # 没有找到，返回空列表
        return []

    def _extract_permissions_from_strings(self, strings: List[Dict[str, Any]]) -> List[str]:
        """从字符串列表中提取权限

        Args:
            strings: 字符串列表

        Returns:
            提取的权限列表
        """
        permissions = []

        # 权限正则表达式模式
        permission_pattern = r"android\.permission\.[A-Z_]+"

        # 遍历所有字符串
        for string_obj in strings:
            string_value = string_obj.get("value", "")

            # 使用正则表达式查找权限
            matches = re.findall(permission_pattern, string_value)
            for match in matches:
                if match not in permissions:
                    permissions.append(match)

        return permissions

    def _calculate_permission_summary(self) -> None:
        """计算权限类型统计"""
        summary = {"dangerous": 0, "normal": 0, "signature": 0, "other": 0}

        for perm in self.results["permissions"]:
            perm_type = perm.get("type", "other").lower()
            if perm_type in summary:
                summary[perm_type] += 1
            else:
                summary["other"] += 1

        self.results["permission_summary"] = summary

    def _get_permission_type(self, permission_name: str) -> str:
        """确定权限的类型

        Args:
            permission_name: 权限名称

        Returns:
            权限类型：dangerous, normal, signature, other
        """
        # 判断是否是高危权限
        if permission_name in self.dangerous_permissions:
            return "dangerous"

        # 基于权限名称的简单判断
        if "READ_" in permission_name or "WRITE_" in permission_name:
            if any(
                keyword in permission_name
                for keyword in ["CONTACTS", "SMS", "PHONE", "LOCATION", "STORAGE", "CALENDAR"]
            ):
                return "dangerous"

        # 常见签名权限
        signature_prefixes = [
            "android.permission.BIND_",
            "com.android.launcher.permission",
            "com.android.vending.permission",
        ]

        if any(permission_name.startswith(prefix) for prefix in signature_prefixes):
            return "signature"

        # 默认为normal类型
        return "normal"

    def _analyze_dangerous_permissions(self) -> List[Dict[str, Any]]:
        """分析高危权限

        Returns:
            高危权限分析结果
        """
        dangerous = []

        for perm in self.results["permissions"]:
            perm_name = perm.get("name", "")

            if perm_name in self.dangerous_permissions:
                info = self.dangerous_permissions[perm_name]
                dangerous.append(
                    {
                        "permission": perm_name,
                        "severity": info["severity"],
                        "description": info["description"],
                    }
                )

        return dangerous

    def _analyze_permission_combinations(self) -> List[Dict[str, Any]]:
        """分析权限组合问题

        Returns:
            权限组合问题分析结果
        """
        issues = []

        # 提取权限名称列表
        permission_names = [p.get("name", "") for p in self.results["permissions"]]

        # 检查危险的权限组合
        dangerous_combinations = [
            {
                "permissions": [
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.RECORD_AUDIO",
                ],
                "severity": "Critical",
                "description": "同时请求位置和录音权限可能表明应用程序正在进行用户监控",
            },
            {
                "permissions": ["android.permission.READ_SMS", "android.permission.INTERNET"],
                "severity": "Critical",
                "description": "读取短信和网络访问的组合可能导致短信内容被泄露",
            },
            {
                "permissions": ["android.permission.CAMERA", "android.permission.INTERNET"],
                "severity": "High",
                "description": "摄像头和网络访问的组合可能导致隐私泄露",
            },
            {
                "permissions": ["android.permission.READ_CONTACTS", "android.permission.INTERNET"],
                "severity": "High",
                "description": "读取联系人和网络访问的组合可能导致联系人数据泄露",
            },
        ]

        # 检查每个危险组合
        for combo in dangerous_combinations:
            combo_permissions = combo["permissions"]
            if all(perm in permission_names for perm in combo_permissions):
                issues.append(
                    {
                        "permissions": combo_permissions,
                        "severity": combo["severity"],
                        "description": combo["description"],
                        "type": "permission_combination",
                    }
                )

        return issues

    def _analyze_permission_usage(self, functions: List[Dict[str, Any]]) -> Dict[str, Any]:
        """分析权限使用情况

        Args:
            functions: 函数列表

        Returns:
            权限使用情况分析结果
        """
        # 与权限相关的API调用映射
        permission_api_mapping = {
            "android.permission.READ_PHONE_STATE": [
                "getDeviceId",
                "getLine1Number",
                "getSimSerialNumber",
                "getSubscriberId",
                "TelephonyManager",
            ],
            "android.permission.ACCESS_FINE_LOCATION": [
                "getLastKnownLocation",
                "requestLocationUpdates",
                "LocationManager",
                "GPS",
            ],
            "android.permission.CAMERA": ["Camera", "CameraManager", "CameraDevice"],
            "android.permission.RECORD_AUDIO": ["AudioRecord", "MediaRecorder", "RECORD_AUDIO"],
            "android.permission.READ_CONTACTS": [
                "ContactsContract",
                "getContentResolver",
                "query",
                "Contacts",
            ],
            "android.permission.READ_SMS": ["SmsManager", "Sms", "ContentResolver", "SMS"],
        }

        # 初始化结果
        result = {"used_permissions": [], "unused_permissions": [], "potential_over_privileged": []}

        # 创建函数名称的集合，用于快速查找
        function_names = set()
        function_signatures = set()

        for func in functions:
            name = func.get("name", "").lower()
            function_names.add(name)

            # 如果有签名，添加到签名集合
            if "signature" in func:
                function_signatures.add(func["signature"].lower())

        # 提取权限名称列表
        permission_names = [p.get("name", "") for p in self.results["permissions"]]

        # 检查每个权限的使用情况
        for permission in permission_names:
            permission_used = False

            # 检查与此权限相关的API调用
            if permission in permission_api_mapping:
                related_apis = permission_api_mapping[permission]

                # 检查函数名称中是否包含相关API
                for api in related_apis:
                    api_lower = api.lower()

                    # 检查函数名称
                    for name in function_names:
                        if api_lower in name:
                            permission_used = True
                            break

                    # 检查函数签名
                    if not permission_used:
                        for signature in function_signatures:
                            if api_lower in signature:
                                permission_used = True
                                break

                    if permission_used:
                        break

            # 将权限添加到相应的列表
            if permission_used:
                result["used_permissions"].append(permission)
            else:
                result["unused_permissions"].append(permission)

                # 检查是否是高危权限
                if permission in self.dangerous_permissions and self.config.get(
                    "analyze_unused_permissions", True
                ):
                    result["potential_over_privileged"].append(
                        {
                            "permission": permission,
                            "severity": self.dangerous_permissions[permission]["severity"],
                            "description": f"请求了权限 {permission} 但未检测到相关API调用，可能是过度请求权限",
                        }
                    )

        return result

    def get_dependencies(self) -> Set[str]:
        """获取此插件依赖的其他插件列表

        Returns:
            依赖插件集合
        """
        # 本插件依赖于能提供字符串和函数信息的插件
        return {"string_extraction_capability", "function_extraction_capability"}

    def provides_capabilities(self) -> Set[str]:
        """获取此插件提供的能力

        Returns:
            能力集合
        """
        return {"permission_analysis", "security_analysis"}
