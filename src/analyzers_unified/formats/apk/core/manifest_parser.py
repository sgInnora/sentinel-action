#!/usr/bin/env python3

"""
原生Manifest解析器
从MobSF移植的AndroidManifest.xml解析功能
"""

import json
import logging
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


# 设置日志
logger = logging.getLogger(__name__)


class ManifestParser:
    """AndroidManifest.xml解析器"""

    # Android权限级别映射
    PERMISSION_LEVELS = {
        "normal": 0,
        "dangerous": 1,
        "signature": 2,
        "signatureOrSystem": 3,
        "privileged": 4,
        "development": 5,
    }

    # Android API级别映射
    API_LEVELS = {
        "1": "Android 1.0",
        "2": "Android 1.1",
        "3": "Android 1.5 (Cupcake)",
        "4": "Android 1.6 (Donut)",
        "5": "Android 2.0 (Eclair)",
        "6": "Android 2.0.1 (Eclair)",
        "7": "Android 2.1 (Eclair)",
        "8": "Android 2.2 (Froyo)",
        "9": "Android 2.3 (Gingerbread)",
        "10": "Android 2.3.3 (Gingerbread)",
        "11": "Android 3.0 (Honeycomb)",
        "12": "Android 3.1 (Honeycomb)",
        "13": "Android 3.2 (Honeycomb)",
        "14": "Android 4.0 (Ice Cream Sandwich)",
        "15": "Android 4.0.3 (Ice Cream Sandwich)",
        "16": "Android 4.1 (Jelly Bean)",
        "17": "Android 4.2 (Jelly Bean)",
        "18": "Android 4.3 (Jelly Bean)",
        "19": "Android 4.4 (KitKat)",
        "20": "Android 4.4W (KitKat Wear)",
        "21": "Android 5.0 (Lollipop)",
        "22": "Android 5.1 (Lollipop)",
        "23": "Android 6.0 (Marshmallow)",
        "24": "Android 7.0 (Nougat)",
        "25": "Android 7.1 (Nougat)",
        "26": "Android 8.0 (Oreo)",
        "27": "Android 8.1 (Oreo)",
        "28": "Android 9 (Pie)",
        "29": "Android 10",
        "30": "Android 11",
        "31": "Android 12",
        "32": "Android 12L",
        "33": "Android 13",
        "34": "Android 14",
        "35": "Android 15",
        "36": "Android 16",
    }

    def __init__(self) -> None:
        """初始化解析器"""
        self.namespace = {"android": "http://schemas.android.com/apk/res/android"}
        self.manifest_data = {}
        self.security_findings = []

    def parse_file(self, manifest_path: Union[str, Path]) -> Dict[str, Any]:
        """解析Manifest文件"""
        manifest_path = Path(manifest_path)

        if not manifest_path.exists():
            raise FileNotFoundError(f"Manifest文件不存在: {manifest_path}")

        # 保存文件路径供StrandHogg检测使用
        self._manifest_file_path = manifest_path

        # 读取并解析XML
        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()
            return self.parse_element(root)
        except ET.ParseError as e:
            logger.error(f"解析Manifest失败: {e}")
            # 尝试处理二进制XML
            return self._parse_binary_xml(manifest_path)

    def parse_string(self, manifest_content: str) -> Dict[str, Any]:
        """解析Manifest字符串"""
        try:
            root = ET.fromstring(manifest_content)
            return self.parse_element(root)
        except ET.ParseError as e:
            logger.error(f"解析Manifest字符串失败: {e}")
            raise

    def parse_element(self, root: ET.Element) -> Dict[str, Any]:
        """解析XML元素"""
        self.manifest_data = {
            "package_name": root.get("package", ""),
            "version_code": root.get(self._android_attr("versionCode"), ""),
            "version_name": root.get(self._android_attr("versionName"), ""),
            "compile_sdk_version": root.get(self._android_attr("compileSdkVersion"), ""),
            "platform_build_version": root.get("platformBuildVersionName", ""),
            "permissions": [],
            "uses_permissions": [],
            "custom_permissions": [],
            "activities": [],
            "services": [],
            "receivers": [],
            "providers": [],
            "exported_components": [],
            "intent_filters": [],
            "browsable_activities": {},
            "deeplinks": [],
            "backup_rules": {},
            "network_security": {},
            "security_issues": [],
        }

        # 解析应用元素
        app_elem = root.find(".//application")
        if app_elem is not None:
            self._parse_application(app_elem)

        # 解析权限
        self._parse_permissions(root)

        # 解析SDK版本
        self._parse_sdk_versions(root)

        # 解析支持的屏幕
        self._parse_supports_screens(root)

        # 执行安全分析
        self._analyze_security()

        return self.manifest_data

    def _android_attr(self, attr_name: str) -> str:
        """获取Android命名空间属性"""
        return f"{{{self.namespace['android']}}}{attr_name}"

    def _parse_application(self, app_elem: ET.Element) -> None:
        """解析application元素"""
        # 基本属性
        self.manifest_data["application"] = {
            "icon": app_elem.get(self._android_attr("icon"), ""),
            "label": app_elem.get(self._android_attr("label"), ""),
            "theme": app_elem.get(self._android_attr("theme"), ""),
            "debuggable": app_elem.get(self._android_attr("debuggable"), "false").lower() == "true",
            "allow_backup": app_elem.get(self._android_attr("allowBackup"), "true").lower()
            == "true",
            "test_only": app_elem.get(self._android_attr("testOnly"), "false").lower() == "true",
            "use_cleartexttraffic": app_elem.get(
                self._android_attr("usesCleartextTraffic"), "true"
            ).lower()
            == "true",
            "network_security_config": app_elem.get(
                self._android_attr("networkSecurityConfig"), ""
            ),
            "backup_agent": app_elem.get(self._android_attr("backupAgent"), ""),
            "full_backup_content": app_elem.get(self._android_attr("fullBackupContent"), ""),
            "data_extraction_rules": app_elem.get(self._android_attr("dataExtractionRules"), ""),
        }

        # 解析组件
        self._parse_activities(app_elem)
        self._parse_services(app_elem)
        self._parse_receivers(app_elem)
        self._parse_providers(app_elem)

    def _parse_activities(self, app_elem: ET.Element) -> None:
        """解析Activity组件"""
        for activity in app_elem.findall(".//activity"):
            activity_data = self._parse_component(activity, "activity")
            self.manifest_data["activities"].append(activity_data)

            # 检查可浏览的Activity
            if self._is_browsable_activity(activity):
                schemes = self._get_url_schemes(activity)
                if schemes:
                    self.manifest_data["browsable_activities"][activity_data["name"]] = schemes

    def _parse_services(self, app_elem: ET.Element) -> None:
        """解析Service组件"""
        for service in app_elem.findall(".//service"):
            service_data = self._parse_component(service, "service")
            self.manifest_data["services"].append(service_data)

    def _parse_receivers(self, app_elem: ET.Element) -> None:
        """解析Receiver组件"""
        for receiver in app_elem.findall(".//receiver"):
            receiver_data = self._parse_component(receiver, "receiver")
            self.manifest_data["receivers"].append(receiver_data)

    def _parse_providers(self, app_elem: ET.Element) -> None:
        """解析Provider组件"""
        for provider in app_elem.findall(".//provider"):
            provider_data = self._parse_component(provider, "provider")
            self.manifest_data["providers"].append(provider_data)

    def _parse_component(self, elem: ET.Element, component_type: str) -> Dict[str, Any]:
        """解析组件通用属性"""
        component_data = {
            "name": elem.get(self._android_attr("name"), ""),
            "exported": self._is_component_exported(elem),
            "permission": elem.get(self._android_attr("permission"), ""),
            "enabled": elem.get(self._android_attr("enabled"), "true").lower() == "true",
            "type": component_type,
        }

        # 解析Intent过滤器
        intent_filters = []
        for intent_filter in elem.findall(".//intent-filter"):
            filter_data = self._parse_intent_filter(intent_filter)
            if filter_data:
                intent_filters.append(filter_data)

        if intent_filters:
            component_data["intent_filters"] = intent_filters

        # 如果组件被导出，添加到导出列表
        if component_data["exported"]:
            self.manifest_data["exported_components"].append(component_data)

        return component_data

    def _is_component_exported(self, elem: ET.Element) -> bool:
        """判断组件是否被导出"""
        # 显式设置
        exported = elem.get(self._android_attr("exported"))
        if exported is not None:
            return exported.lower() == "true"

        # 隐式导出规则：有Intent过滤器的组件默认导出
        if elem.find(".//intent-filter") is not None:
            return True

        # Provider特殊规则
        if elem.tag == "provider":
            # 检查权限属性
            read_permission = elem.get(self._android_attr("readPermission"))
            write_permission = elem.get(self._android_attr("writePermission"))
            if read_permission or write_permission:
                return False

        return False

    def _parse_intent_filter(self, intent_filter: ET.Element) -> Dict[str, Any]:
        """解析Intent过滤器"""
        filter_data = {"actions": [], "categories": [], "data": []}

        # 解析action
        for action in intent_filter.findall(".//action"):
            action_name = action.get(self._android_attr("name"))
            if action_name:
                filter_data["actions"].append(action_name)

        # 解析category
        for category in intent_filter.findall(".//category"):
            category_name = category.get(self._android_attr("name"))
            if category_name:
                filter_data["categories"].append(category_name)

        # 解析data
        for data in intent_filter.findall(".//data"):
            data_elem = {}
            for attr in ["scheme", "host", "port", "path", "pathPattern", "pathPrefix", "mimeType"]:
                value = data.get(self._android_attr(attr))
                if value:
                    data_elem[attr] = value
            if data_elem:
                filter_data["data"].append(data_elem)

        return filter_data if any(filter_data.values()) else None

    def _is_browsable_activity(self, activity: ET.Element) -> bool:
        """检查Activity是否可浏览"""
        for intent_filter in activity.findall(".//intent-filter"):
            categories = [
                cat.get(self._android_attr("name")) for cat in intent_filter.findall(".//category")
            ]
            if "android.intent.category.BROWSABLE" in categories:
                return True
        return False

    def _get_url_schemes(self, activity: ET.Element) -> List[str]:
        """获取Activity的URL schemes"""
        schemes = []
        for intent_filter in activity.findall(".//intent-filter"):
            for data in intent_filter.findall(".//data"):
                scheme = data.get(self._android_attr("scheme"))
                if scheme:
                    schemes.append(scheme)
        return list(set(schemes))

    def _parse_permissions(self, root: ET.Element) -> None:
        """解析权限相关内容"""
        # 使用的权限
        for perm in root.findall(".//uses-permission"):
            perm_name = perm.get(self._android_attr("name"), "")
            if perm_name:
                self.manifest_data["uses_permissions"].append(perm_name)

        # 声明的权限
        for perm in root.findall(".//permission"):
            perm_data = {
                "name": perm.get(self._android_attr("name"), ""),
                "protection_level": perm.get(self._android_attr("protectionLevel"), "normal"),
                "description": perm.get(self._android_attr("description"), ""),
                "label": perm.get(self._android_attr("label"), ""),
            }
            self.manifest_data["custom_permissions"].append(perm_data)

    def _parse_sdk_versions(self, root: ET.Element) -> None:
        """解析SDK版本信息"""
        uses_sdk = root.find(".//uses-sdk")
        if uses_sdk is not None:
            min_sdk = uses_sdk.get(self._android_attr("minSdkVersion"), "")
            target_sdk = uses_sdk.get(self._android_attr("targetSdkVersion"), "")
            max_sdk = uses_sdk.get(self._android_attr("maxSdkVersion"), "")

            self.manifest_data["min_sdk"] = min_sdk
            self.manifest_data["target_sdk"] = target_sdk
            self.manifest_data["max_sdk"] = max_sdk

            # 添加人类可读的版本信息
            if min_sdk:
                self.manifest_data["min_sdk_desc"] = self.API_LEVELS.get(min_sdk, f"API {min_sdk}")
            if target_sdk:
                self.manifest_data["target_sdk_desc"] = self.API_LEVELS.get(
                    target_sdk, f"API {target_sdk}"
                )

    def _parse_supports_screens(self, root: ET.Element) -> None:
        """解析支持的屏幕配置"""
        supports_screens = root.find(".//supports-screens")
        if supports_screens is not None:
            self.manifest_data["supports_screens"] = {
                "small": supports_screens.get(self._android_attr("smallScreens"), "true") == "true",
                "normal": supports_screens.get(self._android_attr("normalScreens"), "true")
                == "true",
                "large": supports_screens.get(self._android_attr("largeScreens"), "true") == "true",
                "xlarge": supports_screens.get(self._android_attr("xlargeScreens"), "true")
                == "true",
                "any_density": supports_screens.get(self._android_attr("anyDensity"), "true")
                == "true",
            }

    def _analyze_security(self) -> None:
        """执行安全分析"""
        issues = []

        # 检查debuggable
        if self.manifest_data.get("application", {}).get("debuggable", False):
            issues.append(
                {
                    "id": "DEBUGGABLE_APP",
                    "severity": "high",
                    "category": "debug",
                    "description": "应用处于可调试状态，生产环境应禁用",
                    "recommendation": '在发布版本中设置 android:debuggable="false"',
                }
            )

        # 检查allowBackup
        if self.manifest_data.get("application", {}).get("allow_backup", True):
            issues.append(
                {
                    "id": "BACKUP_ALLOWED",
                    "severity": "medium",
                    "category": "backup",
                    "description": "应用允许备份，可能导致数据泄露",
                    "recommendation": '如果应用包含敏感数据，设置 android:allowBackup="false"',
                }
            )

        # 检查testOnly
        if self.manifest_data.get("application", {}).get("test_only", False):
            issues.append(
                {
                    "id": "TEST_ONLY_APP",
                    "severity": "info",
                    "category": "test",
                    "description": "应用标记为仅测试，无法从应用商店安装",
                    "recommendation": "发布版本应移除 android:testOnly 属性",
                }
            )

        # 检查明文流量
        if self.manifest_data.get("application", {}).get("use_cleartexttraffic", True):
            issues.append(
                {
                    "id": "CLEARTEXT_TRAFFIC",
                    "severity": "medium",
                    "category": "network",
                    "description": "应用允许明文网络流量",
                    "recommendation": '设置 android:usesCleartextTraffic="false" 并使用HTTPS',
                }
            )

        # 检查导出的组件
        exported_count = len(self.manifest_data.get("exported_components", []))
        if exported_count > 0:
            for component in self.manifest_data["exported_components"]:
                if not component.get("permission"):
                    issues.append(
                        {
                            "id": f"EXPORTED_{component['type'].upper()}_NO_PERMISSION",
                            "severity": "medium",
                            "category": "component",
                            "description": f"{component['type'].title()} {component['name']} 被导出但没有权限保护",
                            "recommendation": '为导出的组件添加权限保护或设置 android:exported="false"',
                        }
                    )

        # 检查目标SDK版本
        target_sdk = self.manifest_data.get("target_sdk", "")
        if target_sdk and target_sdk.isdigit():
            if int(target_sdk) < 30:  # Android 11
                issues.append(
                    {
                        "id": "OUTDATED_TARGET_SDK",
                        "severity": "low",
                        "category": "compatibility",
                        "description": f"目标SDK版本过低 (API {target_sdk})，可能无法使用新特性",
                        "recommendation": "建议更新到较新的API级别（至少API 30）",
                    }
                )

        # 检查危险权限
        dangerous_permissions = [
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.READ_CALENDAR",
            "android.permission.WRITE_CALENDAR",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_PHONE_STATE",
            "android.permission.CALL_PHONE",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.USE_SIP",
            "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.BODY_SENSORS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_WAP_PUSH",
            "android.permission.RECEIVE_MMS",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
        ]

        used_dangerous = [
            p for p in self.manifest_data.get("uses_permissions", []) if p in dangerous_permissions
        ]
        if used_dangerous:
            issues.append(
                {
                    "id": "DANGEROUS_PERMISSIONS",
                    "severity": "info",
                    "category": "permission",
                    "description": f"应用请求了 {len(used_dangerous)} 个危险权限",
                    "details": used_dangerous,
                    "recommendation": "确保只请求必要的权限，并在运行时正确处理权限请求",
                }
            )

        # 检查高风险权限（可能被恶意利用的权限）
        high_risk_permissions = {
            "android.permission.INSTALL_PACKAGES": "允许安装APK，可被用于静默安装恶意应用",
            "android.permission.BIND_DEVICE_ADMIN": "设备管理员权限，可锁定/擦除设备",
            "android.permission.SYSTEM_ALERT_WINDOW": "可在其他应用上方绘制覆盖层，用于钓鱼/点击劫持",
            "android.permission.WRITE_SECURE_SETTINGS": "可修改系统安全设置，极高风险",
            "android.permission.READ_LOGS": "可读取系统日志，可能泄露敏感信息",
        }

        used_perms = self.manifest_data.get("uses_permissions", [])
        for perm, risk_desc in high_risk_permissions.items():
            if perm in used_perms:
                perm_short = perm.rsplit(".", 1)[-1]
                issues.append(
                    {
                        "id": f"HIGH_RISK_PERMISSION_{perm_short}",
                        "severity": "high",
                        "category": "permission",
                        "description": f"应用请求了高风险权限 {perm_short}: {risk_desc}",
                        "recommendation": f"审查 {perm} 的使用必要性，此权限常被恶意软件滥用",
                    }
                )

        # 检查StrandHogg漏洞 (MobSF 2025新特性)
        try:
            from ....static_analyzer.android.strand_hogg_detector import StrandHoggDetector

            detector = StrandHoggDetector()
            # 使用原始文件路径进行检测
            if hasattr(self, "_manifest_file_path"):
                strand_hogg_result = detector.detect(self._manifest_file_path)

                # 添加StrandHogg漏洞到安全问题列表
                for vuln in strand_hogg_result.get("vulnerabilities", []):
                    issues.append(
                        {
                            "id": vuln.get("type", "STRANDHOGG"),
                            "severity": vuln.get("severity", "high"),
                            "category": "strandhogg",
                            "description": vuln.get("issue", ""),
                            "details": vuln.get("details", {}),
                            "component": vuln.get("activity", ""),
                            "recommendation": vuln.get("recommendation", ""),
                        }
                    )

                # 添加StrandHogg警告
                for warn in strand_hogg_result.get("warnings", []):
                    issues.append(
                        {
                            "id": warn.get("type", "STRANDHOGG_WARNING"),
                            "severity": warn.get("severity", "medium"),
                            "category": "strandhogg",
                            "description": warn.get("issue", ""),
                            "component": warn.get("activity", ""),
                            "recommendation": warn.get("recommendation", ""),
                        }
                    )

                # 添加StrandHogg风险级别到元数据
                self.manifest_data["strandhogg_risk_level"] = strand_hogg_result.get(
                    "risk_level", "unknown"
                )
        except ImportError:
            logger.warning("StrandHogg检测器未找到，跳过StrandHogg漏洞检测")
        except Exception as e:
            logger.error(f"StrandHogg检测失败: {e}")

        self.manifest_data["security_issues"] = issues

    def _parse_binary_xml(self, manifest_path: Path) -> Dict[str, Any]:
        """解析二进制XML（AXML）格式"""
        # 这里需要实现二进制XML解析
        # 暂时返回空数据，后续可以集成python-axml等库
        logger.warning("二进制XML解析尚未实现，返回空数据")
        return self.manifest_data

    def get_manifest_info(self) -> Dict[str, Any]:
        """获取解析后的Manifest信息"""
        return self.manifest_data

    def get_security_issues(self) -> List[Dict[str, Any]]:
        """获取安全问题"""
        return self.manifest_data.get("security_issues", [])

    def to_json(self, indent: int = 2) -> str:
        """转换为JSON格式"""
        return json.dumps(self.manifest_data, indent=indent, ensure_ascii=False)


# 便捷函数
def parse_manifest(manifest_path: Union[str, Path]) -> Dict[str, Any]:
    """便捷函数：解析Manifest文件"""
    parser = ManifestParser()
    return parser.parse_file(manifest_path)
