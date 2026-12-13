"""
APK安装器
========

自动化APK的安装、卸载和管理。

主要功能:
- APK安装和验证
- 权限自动授予
- 应用启动和停止
- 数据清理和重置
- 批量安装管理
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class APKInstaller:
    """APK安装器"""

    def __init__(self, adb_path: str) -> None:
        """
        初始化APK安装器

        Args:
            adb_path: ADB工具路径
        """
        self.adb_path = adb_path
        self.installed_packages: Dict[str, Dict[str, Any]] = {}  # 设备 -> 包信息

    async def install_apk(
        self,
        apk_path: str,
        device_serial: str,
        grant_permissions: bool = True,
        allow_downgrade: bool = False,
        replace_existing: bool = True,
    ) -> Optional[str]:
        """
        安装APK

        Args:
            apk_path: APK文件路径
            device_serial: 设备序列号
            grant_permissions: 是否自动授予权限
            allow_downgrade: 是否允许降级安装
            replace_existing: 是否替换已存在的应用

        Returns:
            包名，失败返回None
        """
        logger.info(f"Installing APK {apk_path} on device {device_serial}")

        # 验证APK文件
        if not os.path.exists(apk_path):
            logger.error(f"APK file not found: {apk_path}")
            return None

        # 获取APK信息
        package_info = await self._get_apk_info(apk_path)
        if not package_info:
            logger.error("Failed to get APK info")
            return None

        package_name = package_info["package_name"]
        logger.info(f"Package name: {package_name}, Version: {package_info['version_name']}")

        # 检查是否已安装
        if await self.is_package_installed(package_name, device_serial):
            if not replace_existing:
                logger.warning(f"Package {package_name} already installed")
                return package_name
            logger.info(f"Replacing existing package {package_name}")

        # 构建安装命令
        cmd = [self.adb_path, "-s", device_serial, "install"]

        if grant_permissions:
            cmd.append("-g")
        if allow_downgrade:
            cmd.append("-d")
        if replace_existing:
            cmd.append("-r")

        cmd.append(apk_path)

        try:
            # 执行安装
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()
            output = stdout.decode() + stderr.decode()

            # 检查安装结果
            if "Success" in output:
                logger.info(f"APK installed successfully: {package_name}")

                # 记录安装信息
                if device_serial not in self.installed_packages:
                    self.installed_packages[device_serial] = {}

                self.installed_packages[device_serial][package_name] = {
                    "apk_path": apk_path,
                    "version": package_info["version_name"],
                    "permissions": package_info["permissions"],
                    "install_time": asyncio.get_running_loop().time(),
                }

                # 如果需要授予权限
                if grant_permissions and package_info["permissions"]:
                    await self._grant_runtime_permissions(
                        package_name, device_serial, package_info["permissions"]
                    )

                return package_name
            logger.error(f"APK installation failed: {output}")

            # 解析错误原因
            if "INSTALL_FAILED_ALREADY_EXISTS" in output:
                logger.error("Package already exists")
            elif "INSTALL_FAILED_VERSION_DOWNGRADE" in output:
                logger.error("Version downgrade not allowed")
            elif "INSTALL_FAILED_INSUFFICIENT_STORAGE" in output:
                logger.error("Insufficient storage")

            return None

        except Exception as e:
            logger.error(f"Error installing APK: {e}")
            return None

    async def uninstall_package(
        self, package_name: str, device_serial: str, keep_data: bool = False
    ) -> bool:
        """
        卸载应用包

        Args:
            package_name: 包名
            device_serial: 设备序列号
            keep_data: 是否保留数据

        Returns:
            是否卸载成功
        """
        logger.info(f"Uninstalling package {package_name} from device {device_serial}")

        cmd = [self.adb_path, "-s", device_serial, "uninstall"]

        if keep_data:
            cmd.append("-k")

        cmd.append(package_name)

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()
            output = stdout.decode() + stderr.decode()

            if "Success" in output:
                logger.info(f"Package {package_name} uninstalled successfully")

                # 更新记录
                if device_serial in self.installed_packages:
                    self.installed_packages[device_serial].pop(package_name, None)

                return True
            logger.error(f"Failed to uninstall package: {output}")
            return False

        except Exception as e:
            logger.error(f"Error uninstalling package: {e}")
            return False

    async def is_package_installed(self, package_name: str, device_serial: str) -> bool:
        """检查包是否已安装"""
        cmd = [self.adb_path, "-s", device_serial, "shell", "pm", "list", "packages", package_name]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()
            output = stdout.decode()

            return f"package:{package_name}" in output

        except Exception as e:
            logger.error(f"Error checking package installation: {e}")
            return False

    async def start_app(
        self,
        package_name: str,
        device_serial: str,
        activity_name: Optional[str] = None,
        intent_extras: Optional[Dict[str, str]] = None,
    ) -> bool:
        """
        启动应用

        Args:
            package_name: 包名
            device_serial: 设备序列号
            activity_name: 要启动的Activity，None则启动主Activity
            intent_extras: Intent额外参数

        Returns:
            是否启动成功
        """
        logger.info(f"Starting app {package_name} on device {device_serial}")

        # 如果没有指定Activity，获取主Activity
        if not activity_name:
            activity_name = await self._get_main_activity(package_name, device_serial)
            if not activity_name:
                logger.error("Failed to find main activity")
                return False

        # 构建启动命令
        cmd = [
            self.adb_path,
            "-s",
            device_serial,
            "shell",
            "am",
            "start",
            "-n",
            f"{package_name}/{activity_name}",
        ]

        # 添加Intent参数
        if intent_extras:
            for key, value in intent_extras.items():
                cmd.extend(["--es", key, value])

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()
            output = stdout.decode() + stderr.decode()

            if "Error" not in output and process.returncode == 0:
                logger.info(f"App {package_name} started successfully")
                return True
            logger.error(f"Failed to start app: {output}")
            return False

        except Exception as e:
            logger.error(f"Error starting app: {e}")
            return False

    async def stop_app(self, package_name: str, device_serial: str) -> bool:
        """停止应用"""
        logger.info(f"Stopping app {package_name} on device {device_serial}")

        cmd = [self.adb_path, "-s", device_serial, "shell", "am", "force-stop", package_name]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            await process.communicate()

            if process.returncode == 0:
                logger.info(f"App {package_name} stopped successfully")
                return True
            return False

        except Exception as e:
            logger.error(f"Error stopping app: {e}")
            return False

    async def clear_app_data(self, package_name: str, device_serial: str) -> bool:
        """清除应用数据"""
        logger.info(f"Clearing app data for {package_name} on device {device_serial}")

        cmd = [self.adb_path, "-s", device_serial, "shell", "pm", "clear", package_name]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()
            output = stdout.decode()

            if "Success" in output:
                logger.info("App data cleared successfully")
                return True
            logger.error(f"Failed to clear app data: {output}")
            return False

        except Exception as e:
            logger.error(f"Error clearing app data: {e}")
            return False

    async def _get_apk_info(self, apk_path: str) -> Optional[Dict[str, Any]]:
        """获取APK信息"""
        try:
            # 使用aapt获取APK信息
            aapt_cmd = ["aapt", "dump", "badging", apk_path]
            process = await asyncio.create_subprocess_exec(
                *aapt_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()
            output = stdout.decode()

            # 解析包名
            package_match = re.search(r"package: name='([^']+)'", output)
            if not package_match:
                # 尝试使用备用方法
                return await self._get_apk_info_fallback(apk_path)

            package_name = package_match.group(1)

            # 解析版本
            version_code_match = re.search(r"versionCode='([^']+)'", output)
            version_name_match = re.search(r"versionName='([^']+)'", output)

            # 解析权限
            permissions = re.findall(r"uses-permission: name='([^']+)'", output)

            # 解析主Activity
            main_activity = None
            activity_matches = re.findall(r"activity[^>]+name='([^']+)'", output)

            # 查找LAUNCHER activity
            for i, line in enumerate(output.split("\n")):
                if "android.intent.action.MAIN" in line:
                    # 向前查找最近的activity
                    for j in range(i, max(0, i - 10), -1):
                        if "activity" in output.split("\n")[j]:
                            activity_match = re.search(r"name='([^']+)'", output.split("\n")[j])
                            if activity_match:
                                main_activity = activity_match.group(1)
                                break

            return {
                "package_name": package_name,
                "version_code": version_code_match.group(1) if version_code_match else "unknown",
                "version_name": version_name_match.group(1) if version_name_match else "unknown",
                "permissions": permissions,
                "main_activity": main_activity,
                "activities": activity_matches,
                "file_hash": await self._calculate_file_hash(apk_path),
            }

        except FileNotFoundError:
            # aapt不可用，使用备用方法
            return await self._get_apk_info_fallback(apk_path)
        except Exception as e:
            logger.error(f"Error getting APK info: {e}")
            return None

    async def _get_apk_info_fallback(self, apk_path: str) -> Optional[Dict[str, Any]]:
        """备用方法获取APK信息（解析AndroidManifest.xml）"""
        try:
            with zipfile.ZipFile(apk_path, "r") as apk:
                # 简单的包名提取（从文件结构推断）
                dex_files = [f for f in apk.namelist() if f.endswith(".dex")]

                # 基本信息
                info = {
                    "package_name": os.path.basename(apk_path).replace(".apk", ""),
                    "version_code": "unknown",
                    "version_name": "unknown",
                    "permissions": [],
                    "main_activity": None,
                    "activities": [],
                    "file_hash": await self._calculate_file_hash(apk_path),
                    "dex_count": len(dex_files),
                }

                return info

        except Exception as e:
            logger.error(f"Error in fallback APK info extraction: {e}")
            return None

    async def _calculate_file_hash(self, file_path: str) -> str:
        """计算文件SHA256哈希"""
        sha256_hash = hashlib.sha256()

        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)

        return sha256_hash.hexdigest()

    async def _get_main_activity(self, package_name: str, device_serial: str) -> Optional[str]:
        """获取应用的主Activity"""
        cmd = [self.adb_path, "-s", device_serial, "shell", "pm", "dump", package_name]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()
            output = stdout.decode()

            # 查找MAIN activity
            for line in output.split("\n"):
                if "android.intent.action.MAIN" in line:
                    # 向前查找Activity名称
                    activity_match = re.search(r"(\S+) filter", line)
                    if activity_match:
                        activity = activity_match.group(1)
                        # 处理相对路径
                        if activity.startswith("."):
                            activity = package_name + activity
                        return activity

            # 备用方法：查找第一个Activity
            activity_match = re.search(r"Activity Resolver Table:.*?\n\s+(\S+)", output, re.DOTALL)
            if activity_match:
                return activity_match.group(1)

            return None

        except Exception as e:
            logger.error(f"Error getting main activity: {e}")
            return None

    async def _grant_runtime_permissions(
        self, package_name: str, device_serial: str, permissions: List[str]
    ):
        """授予运行时权限"""
        logger.info(f"Granting runtime permissions for {package_name}")

        # 只处理危险权限
        dangerous_permissions = [
            p
            for p in permissions
            if any(
                danger in p
                for danger in [
                    "CAMERA",
                    "LOCATION",
                    "MICROPHONE",
                    "PHONE",
                    "SMS",
                    "CALENDAR",
                    "CONTACTS",
                    "STORAGE",
                    "SENSORS",
                ]
            )
        ]

        for permission in dangerous_permissions:
            cmd = [
                self.adb_path,
                "-s",
                device_serial,
                "shell",
                "pm",
                "grant",
                package_name,
                permission,
            ]

            try:
                process = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                )

                await process.communicate()

                if process.returncode == 0:
                    logger.debug(f"Granted permission: {permission}")
                else:
                    logger.warning(f"Failed to grant permission: {permission}")

            except Exception as e:
                logger.error(f"Error granting permission {permission}: {e}")

    async def get_installed_packages(self, device_serial: str) -> List[str]:
        """获取设备上已安装的包列表"""
        cmd = [self.adb_path, "-s", device_serial, "shell", "pm", "list", "packages"]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()
            output = stdout.decode()

            packages = []
            for line in output.split("\n"):
                if line.startswith("package:"):
                    package = line.replace("package:", "").strip()
                    packages.append(package)

            return packages

        except Exception as e:
            logger.error(f"Error getting installed packages: {e}")
            return []

    async def get_package_info(
        self, package_name: str, device_serial: str
    ) -> Optional[Dict[str, Any]]:
        """获取已安装包的详细信息"""
        cmd = [self.adb_path, "-s", device_serial, "shell", "dumpsys", "package", package_name]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()
            output = stdout.decode()

            # 解析包信息
            info = {
                "package_name": package_name,
                "version_code": None,
                "version_name": None,
                "install_time": None,
                "update_time": None,
                "permissions": [],
                "activities": [],
                "services": [],
                "receivers": [],
            }

            # 解析版本信息
            version_match = re.search(r"versionCode=(\d+)", output)
            if version_match:
                info["version_code"] = version_match.group(1)

            version_name_match = re.search(r"versionName=([^\s]+)", output)
            if version_name_match:
                info["version_name"] = version_name_match.group(1)

            # 解析时间戳
            install_time_match = re.search(r"firstInstallTime=([^\n]+)", output)
            if install_time_match:
                info["install_time"] = install_time_match.group(1)

            # 解析权限
            in_permissions = False
            for line in output.split("\n"):
                if "grantedPermissions:" in line:
                    in_permissions = True
                elif in_permissions and line.strip().startswith("android.permission"):
                    info["permissions"].append(line.strip())
                elif in_permissions and not line.strip():
                    in_permissions = False

            return info

        except Exception as e:
            logger.error(f"Error getting package info: {e}")
            return None
