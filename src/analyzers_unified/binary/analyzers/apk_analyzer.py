#!/usr/bin/env python3
"""
APK文件分析器

此模块是APK文件分析的实现，继承自BaseAnalyzer，提供APK文件的分析功能。
"""

import logging
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Dict, List, Optional, Set

from src.analyzers_unified.binary.analyzers.base import BaseAnalyzer
from src.analyzers_unified.binary.plugins.plugin_manager import plugin_manager


# 设置日志
logger = logging.getLogger("binary_analyzer.apk")


class APKAnalyzer(BaseAnalyzer):
    """APK文件分析器，集成各种APK分析插件"""

    def __init__(self) -> None:
        """初始化APK分析器"""
        super().__init__("apk")
        self.temp_dirs = []  # 跟踪临时目录
        self._load_plugins()

    def __del__(self) -> None:
        """析构函数，确保清理临时文件"""
        self._cleanup_temp_dirs()

    def _load_plugins(self) -> None:
        """加载所有APK分析插件"""
        try:
            # 使用插件管理器加载APK插件
            self.plugins = plugin_manager.load_plugins("apk")
            logger.info(f"已加载 {len(self.plugins)} 个APK插件")
        except Exception as e:
            logger.error(f"加载APK插件时出错: {e!s}")

    def _is_valid_file(self, file_path: str) -> bool:
        """检查文件是否为有效的APK文件

        Args:
            file_path: 文件路径

        Returns:
            如果是有效的APK文件，则返回True
        """
        if not file_path.lower().endswith(".apk"):
            return False

        try:
            # 检查是否为有效的ZIP文件
            with zipfile.ZipFile(file_path, "r") as z:
                # 检查是否包含AndroidManifest.xml
                file_list = z.namelist()
                return "AndroidManifest.xml" in file_list
        except zipfile.BadZipFile:
            return False
        except Exception:
            return False

    def get_apk_info(self, file_path: str) -> Dict[str, Any]:
        """获取APK文件的详细信息

        Args:
            file_path: APK文件路径

        Returns:
            包含APK文件详细信息的字典
        """
        if not self._is_valid_file(file_path):
            return {"error": "不是有效的APK文件"}

        try:
            # 创建临时目录
            temp_dir = tempfile.mkdtemp(prefix="apk_analysis_")
            self.temp_dirs.append(temp_dir)

            # 使用apktool解包APK
            decoded_dir = self._decode_apk(file_path, temp_dir)
            if not decoded_dir:
                return {"error": "解包APK失败"}

            # 解析AndroidManifest.xml
            manifest_path = os.path.join(decoded_dir, "AndroidManifest.xml")
            manifest_info = self._parse_manifest(manifest_path)

            # 获取组件信息
            components = self._extract_components(manifest_path)

            # 获取权限信息
            permissions = self._extract_permissions(manifest_path)

            # 获取使用的库文件
            libraries = self._extract_libraries(decoded_dir)

            # 获取资源信息
            resources = self._extract_resources(decoded_dir)

            # 组合结果
            result = {
                "manifest_info": manifest_info,
                "components": components,
                "permissions": permissions,
                "libraries": libraries,
                "resources": resources,
            }

            return result
        except Exception as e:
            logger.error(f"获取APK信息时出错: {e!s}")
            return {"error": str(e)}
        finally:
            # 清理临时目录
            self._cleanup_temp_dirs()

    def _decode_apk(self, apk_path: str, output_dir: str) -> Optional[str]:
        """使用apktool解包APK文件

        Args:
            apk_path: APK文件路径
            output_dir: 输出目录

        Returns:
            解包后的目录路径，如果解包失败则返回None
        """
        try:
            decoded_dir = os.path.join(output_dir, "decoded")
            os.makedirs(decoded_dir, exist_ok=True)

            # 执行apktool命令
            result = subprocess.run(
                ["apktool", "d", apk_path, "-o", decoded_dir, "-f"], capture_output=True, text=True
            )

            if result.returncode != 0:
                logger.error(f"APK解包失败: {result.stderr}")
                return None

            logger.info(f"APK成功解包到: {decoded_dir}")
            return decoded_dir

        except Exception as e:
            logger.error(f"解包APK出错: {e!s}")
            return None

    def _parse_manifest(self, manifest_path: str) -> Dict[str, Any]:
        """解析AndroidManifest.xml文件

        Args:
            manifest_path: AndroidManifest.xml路径

        Returns:
            解析结果字典
        """
        if not os.path.exists(manifest_path):
            return {"error": "AndroidManifest.xml不存在"}

        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()

            # 命名空间
            ns = {"android": "http://schemas.android.com/apk/res/android"}

            # 获取应用信息
            package_name = root.get("package", "")

            # 获取版本信息
            version_code = root.get("{http://schemas.android.com/apk/res/android}versionCode", "")
            version_name = root.get("{http://schemas.android.com/apk/res/android}versionName", "")

            # 获取SDK信息
            uses_sdk = root.find("./uses-sdk", ns)
            min_sdk = ""
            target_sdk = ""
            if uses_sdk is not None:
                min_sdk = uses_sdk.get(
                    "{http://schemas.android.com/apk/res/android}minSdkVersion", ""
                )
                target_sdk = uses_sdk.get(
                    "{http://schemas.android.com/apk/res/android}targetSdkVersion", ""
                )

            # 应用信息
            application = root.find("./application", ns)
            app_label = ""
            debug_mode = False
            allow_backup = False

            if application is not None:
                app_label = application.get("{http://schemas.android.com/apk/res/android}label", "")
                debug_mode = (
                    application.get("{http://schemas.android.com/apk/res/android}debuggable", "")
                    == "true"
                )
                allow_backup = (
                    application.get("{http://schemas.android.com/apk/res/android}allowBackup", "")
                    == "true"
                )

            return {
                "package_name": package_name,
                "version_code": version_code,
                "version_name": version_name,
                "min_sdk": min_sdk,
                "target_sdk": target_sdk,
                "app_label": app_label,
                "debug_mode": debug_mode,
                "allow_backup": allow_backup,
            }

        except Exception as e:
            logger.error(f"解析AndroidManifest.xml时出错: {e!s}")
            return {"error": str(e)}

    def _extract_components(self, manifest_path: str) -> Dict[str, List[str]]:
        """从AndroidManifest.xml提取组件信息

        Args:
            manifest_path: AndroidManifest.xml路径

        Returns:
            组件信息字典
        """
        components = {"activities": [], "services": [], "receivers": [], "providers": []}

        if not os.path.exists(manifest_path):
            return components

        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()

            # 命名空间
            ns = {"android": "http://schemas.android.com/apk/res/android"}

            # 查找应用节点
            application = root.find("./application", ns)

            if application is not None:
                # 提取Activity组件
                for activity in application.findall("./activity", ns):
                    name = activity.get("{http://schemas.android.com/apk/res/android}name", "")
                    if name:
                        components["activities"].append(name)

                # 提取Service组件
                for service in application.findall("./service", ns):
                    name = service.get("{http://schemas.android.com/apk/res/android}name", "")
                    if name:
                        components["services"].append(name)

                # 提取Receiver组件
                for receiver in application.findall("./receiver", ns):
                    name = receiver.get("{http://schemas.android.com/apk/res/android}name", "")
                    if name:
                        components["receivers"].append(name)

                # 提取Provider组件
                for provider in application.findall("./provider", ns):
                    name = provider.get("{http://schemas.android.com/apk/res/android}name", "")
                    if name:
                        components["providers"].append(name)

        except Exception as e:
            logger.error(f"提取组件信息时出错: {e!s}")

        return components

    def _extract_permissions(self, manifest_path: str) -> List[Dict[str, Any]]:
        """从AndroidManifest.xml提取权限信息

        Args:
            manifest_path: AndroidManifest.xml路径

        Returns:
            权限信息列表
        """
        permissions = []

        if not os.path.exists(manifest_path):
            return permissions

        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()

            # 提取权限声明
            for permission in root.findall(
                "./uses-permission", {"android": "http://schemas.android.com/apk/res/android"}
            ):
                name = permission.get("{http://schemas.android.com/apk/res/android}name", "")
                if name:
                    permissions.append({"name": name, "type": self._classify_permission(name)})

        except Exception as e:
            logger.error(f"提取权限信息时出错: {e!s}")

        return permissions

    def _classify_permission(self, permission: str) -> str:
        """对权限进行分类

        Args:
            permission: 权限名称

        Returns:
            权限类型 (normal, dangerous, signature, development)
        """
        dangerous_permissions = {
            "android.permission.READ_CALENDAR",
            "android.permission.WRITE_CALENDAR",
            "android.permission.CAMERA",
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.GET_ACCOUNTS",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_PHONE_NUMBERS",
            "android.permission.CALL_PHONE",
            "android.permission.ANSWER_PHONE_CALLS",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.ADD_VOICEMAIL",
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
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.ACCESS_MEDIA_LOCATION",
        }

        signature_permissions = {
            "android.permission.READ_LOGS",
            "android.permission.READ_FRAME_BUFFER",
            "android.permission.INSTALL_PACKAGES",
            "android.permission.DELETE_PACKAGES",
            "android.permission.FACTORY_TEST",
            "android.permission.BROADCAST_PACKAGE_REMOVED",
            "android.permission.BROADCAST_SMS",
            "android.permission.BROADCAST_WAP_PUSH",
            "android.permission.MOUNT_UNMOUNT_FILESYSTEMS",
        }

        development_permissions = {
            "android.permission.SET_DEBUG_APP",
            "android.permission.DUMP",
            "android.permission.ACCESS_MOCK_LOCATION",
        }

        if permission in dangerous_permissions:
            return "dangerous"
        if permission in signature_permissions:
            return "signature"
        if permission in development_permissions:
            return "development"
        return "normal"

    def _extract_libraries(self, decoded_dir: str) -> List[str]:
        """提取APK使用的库文件

        Args:
            decoded_dir: 解包后的APK目录

        Returns:
            库文件列表
        """
        libraries = []

        # 检查lib目录
        lib_dir = os.path.join(decoded_dir, "lib")
        if os.path.exists(lib_dir) and os.path.isdir(lib_dir):
            # 遍历lib目录下的所有库文件
            for root, _, files in os.walk(lib_dir):
                for file in files:
                    if file.endswith(".so"):
                        # 记录相对路径
                        rel_path = os.path.relpath(os.path.join(root, file), lib_dir)
                        libraries.append(rel_path)

        # 检查assets目录
        assets_dir = os.path.join(decoded_dir, "assets")
        if os.path.exists(assets_dir) and os.path.isdir(assets_dir):
            # 遍历assets目录下的所有库文件
            for root, _, files in os.walk(assets_dir):
                for file in files:
                    if file.endswith(".so"):
                        # 记录相对路径
                        rel_path = os.path.relpath(os.path.join(root, file), assets_dir)
                        libraries.append("assets/" + rel_path)

        return libraries

    def _extract_resources(self, decoded_dir: str) -> Dict[str, int]:
        """提取APK资源信息

        Args:
            decoded_dir: 解包后的APK目录

        Returns:
            资源类型统计字典
        """
        resources = {
            "layouts": 0,
            "drawables": 0,
            "strings": 0,
            "styles": 0,
            "animations": 0,
            "raw": 0,
            "other": 0,
        }

        # 检查res目录
        res_dir = os.path.join(decoded_dir, "res")
        if os.path.exists(res_dir) and os.path.isdir(res_dir):
            # 计算各类资源数量
            for item in os.listdir(res_dir):
                item_path = os.path.join(res_dir, item)
                if os.path.isdir(item_path):
                    if item.startswith("layout"):
                        resources["layouts"] += len(os.listdir(item_path))
                    elif item.startswith("drawable") or item.startswith("mipmap"):
                        resources["drawables"] += len(os.listdir(item_path))
                    elif item.startswith("values"):
                        # 检查values目录下的文件
                        for value_file in os.listdir(item_path):
                            if value_file.startswith("strings"):
                                resources["strings"] += 1
                            elif value_file.startswith("style"):
                                resources["styles"] += 1
                            else:
                                resources["other"] += 1
                    elif item.startswith("anim"):
                        resources["animations"] += len(os.listdir(item_path))
                    elif item == "raw":
                        resources["raw"] += len(os.listdir(item_path))
                    else:
                        resources["other"] += len(os.listdir(item_path))

        return resources

    def _cleanup_temp_dirs(self) -> None:
        """清理临时目录"""
        for temp_dir in self.temp_dirs:
            try:
                if os.path.exists(temp_dir):
                    import shutil

                    shutil.rmtree(temp_dir)
                    logger.debug(f"已删除临时目录: {temp_dir}")
            except Exception as e:
                logger.warning(f"清理临时目录出错: {e!s}")

        # 清空临时目录列表
        self.temp_dirs = []
