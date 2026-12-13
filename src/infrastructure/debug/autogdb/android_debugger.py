#!/usr/bin/env python3

"""
Android应用调试器模块

提供Android应用的调试功能，包括APK解析、进程查找和附加等。
"""

import asyncio
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple, Union

from .gdb_wrapper import GDBWrapper


logger = logging.getLogger(__name__)


class AndroidDebugger:
    """Android应用调试器，提供对Android应用的调试功能"""

    def __init__(self, config: Dict[str, Any] = None) -> None:
        """初始化Android调试器

        Args:
            config: 配置参数
        """
        self.config = config or {}
        self.adb_path = self.config.get("adb_path") or self._find_adb()
        self.apktool_path = self.config.get("apktool_path") or self._find_apktool()
        self.temp_dir = None
        self.package_name = None
        self.main_activity = None
        self.arch = None
        self.gdb_wrapper = None
        self.process_id = None
        self.is_rooted = False
        self.remote_port = self.config.get("remote_port", 8888)

    def _find_adb(self) -> str:
        """查找ADB路径

        Returns:
            ADB可执行文件路径
        """
        # 常见的ADB路径
        adb_paths = [
            "/usr/bin/adb",
            "/usr/local/bin/adb",
            "/opt/homebrew/bin/adb",
            os.path.expanduser("~/Library/Android/sdk/platform-tools/adb"),
        ]

        # 尝试从PATH环境变量中查找
        try:
            which_adb = subprocess.check_output(["which", "adb"], universal_newlines=True).strip()
            if which_adb:
                return which_adb
        except subprocess.SubprocessError:
            pass

        # 检查已知路径
        for path in adb_paths:
            if os.path.exists(path) and os.access(path, os.X_OK):
                return path

        # 如果未找到，使用默认值并记录警告
        logger.warning("未找到ADB可执行文件，将使用'adb'命令")
        return "adb"

    def _find_apktool(self) -> str:
        """查找apktool路径

        Returns:
            apktool脚本或JAR文件路径
        """
        # 常见的apktool路径
        apktool_paths = [
            "/usr/bin/apktool",
            "/usr/local/bin/apktool",
            "/opt/homebrew/bin/apktool",
            os.path.expanduser("~/Library/Android/apktool/apktool.jar"),
        ]

        # 尝试从PATH环境变量中查找
        try:
            which_apktool = subprocess.check_output(
                ["which", "apktool"], universal_newlines=True
            ).strip()
            if which_apktool:
                return which_apktool
        except subprocess.SubprocessError:
            pass

        # 检查已知路径
        for path in apktool_paths:
            if os.path.exists(path):
                return path

        # 如果未找到，使用默认值并记录警告
        logger.warning("未找到apktool，将使用'apktool'命令")
        return "apktool"

    async def run_adb_command(self, args: List[str], timeout: float = 30) -> Tuple[int, str, str]:
        """运行ADB命令

        Args:
            args: ADB命令参数
            timeout: 命令超时时间(秒)

        Returns:
            返回码、标准输出、标准错误元组
        """
        try:
            # 构建完整命令
            cmd = [self.adb_path] + args

            # 创建进程
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            # 等待进程执行完成
            try:
                stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
                return (
                    process.returncode,
                    stdout.decode("utf-8", errors="replace"),
                    stderr.decode("utf-8", errors="replace"),
                )
            except TimeoutError:
                # 如果超时，终止进程
                try:
                    process.terminate()
                    await process.wait()
                except Exception:
                    pass
                return -1, "", "Command timed out"
        except Exception as e:
            logger.error(f"运行ADB命令时出错: {e}")
            return -1, "", str(e)

    async def analyze_apk(self, apk_path: str) -> Dict[str, Any]:
        """分析APK文件

        Args:
            apk_path: APK文件路径

        Returns:
            分析结果字典
        """
        if not os.path.exists(apk_path):
            logger.error(f"APK文件不存在: {apk_path}")
            return {}

        try:
            # 创建临时目录
            self.temp_dir = tempfile.mkdtemp(prefix="autogdb_apk_")
            logger.info(f"已创建临时目录: {self.temp_dir}")

            # 使用apktool解码APK
            if self.apktool_path.endswith(".jar"):
                # 如果是JAR文件，使用java命令运行
                cmd = [
                    "java",
                    "-jar",
                    self.apktool_path,
                    "d",
                    "-f",
                    "-o",
                    os.path.join(self.temp_dir, "decoded"),
                    apk_path,
                ]
            else:
                cmd = [
                    self.apktool_path,
                    "d",
                    "-f",
                    "-o",
                    os.path.join(self.temp_dir, "decoded"),
                    apk_path,
                ]

            logger.info(f"正在使用apktool解码APK: {' '.join(cmd)}")
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()
            if process.returncode != 0:
                logger.error(f"解码APK失败: {stderr.decode('utf-8', errors='replace')}")
                return {}

            logger.info("APK解码成功")

            # 解析AndroidManifest.xml
            manifest_path = os.path.join(self.temp_dir, "decoded", "AndroidManifest.xml")
            if not os.path.exists(manifest_path):
                logger.error(f"找不到AndroidManifest.xml: {manifest_path}")
                return {}

            logger.info(f"正在解析AndroidManifest.xml: {manifest_path}")
            manifest_info = self._parse_manifest(manifest_path)

            self.package_name = manifest_info.get("package_name")
            self.main_activity = manifest_info.get("main_activity")

            # 解析库文件确定架构
            lib_dir = os.path.join(self.temp_dir, "decoded", "lib")
            if os.path.exists(lib_dir):
                archs = os.listdir(lib_dir)
                if archs:
                    # 优先使用arm64-v8a
                    if "arm64-v8a" in archs:
                        self.arch = "arm64-v8a"
                    elif "armeabi-v7a" in archs:
                        self.arch = "armeabi-v7a"
                    elif "x86_64" in archs:
                        self.arch = "x86_64"
                    elif "x86" in archs:
                        self.arch = "x86"
                    else:
                        self.arch = archs[0]

            result = {
                "package_name": self.package_name,
                "main_activity": self.main_activity,
                "architecture": self.arch,
                "manifest": manifest_info,
                "temp_dir": self.temp_dir,
            }

            logger.info(f"APK分析完成: {result}")
            return result
        except Exception as e:
            logger.error(f"分析APK时出错: {e}")
            return {}

    def _parse_manifest(self, manifest_path: str) -> Dict[str, Any]:
        """解析AndroidManifest.xml

        Args:
            manifest_path: AndroidManifest.xml文件路径

        Returns:
            清单信息字典
        """
        try:
            # 注册Android命名空间
            ns = {"android": "http://schemas.android.com/apk/res/android"}

            # 解析XML
            tree = ET.parse(manifest_path)
            root = tree.getroot()

            # 获取包名
            package_name = root.get("package")

            # 查找主Activity
            main_activity = None
            launcher_activities = []

            # 查找活动和意图过滤器
            for activity_elem in root.findall(".//activity", ns):
                activity_name = activity_elem.get("{{{}}}name".format(ns["android"]))

                # 处理相对路径
                if activity_name and activity_name.startswith("."):
                    activity_name = package_name + activity_name
                elif activity_name and "." not in activity_name:
                    activity_name = package_name + "." + activity_name

                # 查找启动器意图
                for intent_filter in activity_elem.findall(".//intent-filter"):
                    has_main = False
                    has_launcher = False

                    for action in intent_filter.findall("action"):
                        action_name = action.get("{{{}}}name".format(ns["android"]))
                        if action_name == "android.intent.action.MAIN":
                            has_main = True

                    for category in intent_filter.findall("category"):
                        category_name = category.get("{{{}}}name".format(ns["android"]))
                        if category_name == "android.intent.category.LAUNCHER":
                            has_launcher = True

                    if has_main and has_launcher:
                        launcher_activities.append(activity_name)

            # 如果找到了启动器活动，使用第一个
            if launcher_activities:
                main_activity = launcher_activities[0]

            # 获取权限
            permissions = []
            for perm_elem in root.findall(".//uses-permission", ns):
                perm_name = perm_elem.get("{{{}}}name".format(ns["android"]))
                if perm_name:
                    permissions.append(perm_name)

            # 获取最小和目标SDK版本
            min_sdk = None
            target_sdk = None

            sdk_elem = root.find(".//uses-sdk", ns)
            if sdk_elem is not None:
                min_sdk = sdk_elem.get("{{{}}}minSdkVersion".format(ns["android"]))
                target_sdk = sdk_elem.get("{{{}}}targetSdkVersion".format(ns["android"]))

            return {
                "package_name": package_name,
                "main_activity": main_activity,
                "launcher_activities": launcher_activities,
                "permissions": permissions,
                "min_sdk": min_sdk,
                "target_sdk": target_sdk,
            }
        except Exception as e:
            logger.error(f"解析AndroidManifest.xml时出错: {e}")
            return {}

    async def check_device(self) -> bool:
        """检查设备连接

        Returns:
            设备是否可用
        """
        try:
            returncode, stdout, stderr = await self.run_adb_command(["devices"])
            if returncode != 0:
                logger.error(f"ADB命令失败: {stderr}")
                return False

            # 检查输出中是否包含设备
            lines = stdout.strip().split("\n")
            if len(lines) <= 1:
                logger.error("未检测到已连接的设备")
                return False

            # 检查设备是否为离线状态
            for line in lines[1:]:
                if "offline" in line:
                    logger.error("检测到离线设备")
                    return False
                if "device" in line:
                    device_id = line.split()[0]
                    logger.info(f"已连接到设备: {device_id}")

                    # 检查设备是否已root
                    await self.check_root()
                    return True

            logger.error("未找到有效设备")
            return False
        except Exception as e:
            logger.error(f"检查设备时出错: {e}")
            return False

    async def check_root(self) -> bool:
        """检查设备是否已root

        Returns:
            设备是否已root
        """
        try:
            # 尝试执行su命令
            returncode, stdout, stderr = await self.run_adb_command(["shell", "su", "-c", "id"])

            # 如果成功执行且输出包含root，则认为设备已root
            if returncode == 0 and "root" in stdout:
                logger.info("设备已root")
                self.is_rooted = True
                return True

            logger.warning("设备未root，部分功能可能不可用")
            self.is_rooted = False
            return False
        except Exception as e:
            logger.error(f"检查root状态时出错: {e}")
            self.is_rooted = False
            return False

    async def get_process_id(self, package_name: str = None) -> Optional[int]:
        """获取应用进程ID

        Args:
            package_name: 应用包名，如果为None则使用当前包名

        Returns:
            进程ID，如果未找到则返回None
        """
        if not package_name:
            package_name = self.package_name

        if not package_name:
            logger.error("未指定包名")
            return None

        try:
            # 使用ps命令获取进程
            if self.is_rooted:
                # 如果已root，使用root权限执行
                returncode, stdout, stderr = await self.run_adb_command(
                    ["shell", "su", "-c", f"ps -A | grep {package_name}"]
                )
            else:
                returncode, stdout, stderr = await self.run_adb_command(
                    ["shell", f"ps -A | grep {package_name}"]
                )

            # 解析输出
            lines = stdout.strip().split("\n")
            for line in lines:
                parts = line.split()
                if len(parts) >= 2 and package_name in line:
                    try:
                        pid = int(parts[1])
                        logger.info(f"找到进程 {package_name}, PID: {pid}")
                        self.process_id = pid
                        return pid
                    except ValueError:
                        continue

            logger.warning(f"找不到进程 {package_name}")
            return None
        except Exception as e:
            logger.error(f"获取进程ID时出错: {e}")
            return None

    async def start_app(self, package_name: str = None, activity: str = None) -> bool:
        """启动应用

        Args:
            package_name: 应用包名，如果为None则使用当前包名
            activity: 活动名称，如果为None则使用主活动

        Returns:
            启动是否成功
        """
        if not package_name:
            package_name = self.package_name

        if not activity:
            activity = self.main_activity

        if not package_name or not activity:
            logger.error("未指定包名或活动名称")
            return False

        try:
            # 构建启动命令
            intent = f"{package_name}/{activity}"

            # 启动应用
            returncode, stdout, stderr = await self.run_adb_command(
                ["shell", "am", "start", "-n", intent]
            )

            if returncode != 0 or "Error" in stdout:
                logger.error(f"启动应用失败: {stdout} {stderr}")
                return False

            logger.info(f"应用已启动: {intent}")

            # 获取进程ID
            await asyncio.sleep(2)  # 等待应用启动
            if await self.get_process_id(package_name) is None:
                logger.warning("无法获取应用进程ID")
                return False

            return True
        except Exception as e:
            logger.error(f"启动应用时出错: {e}")
            return False

    async def setup_debug(self) -> bool:
        """设置调试环境

        Returns:
            设置是否成功
        """
        if not self.process_id:
            logger.error("未获取进程ID")
            return False

        try:
            # 如果设备已root，通过在目标进程中运行gdbserver来设置调试环境
            if self.is_rooted:
                # 推送gdbserver到设备
                gdbserver_path = self.config.get("gdbserver_path")
                if not gdbserver_path or not os.path.exists(gdbserver_path):
                    logger.error("未指定gdbserver路径或文件不存在")
                    return False

                dest_path = "/data/local/tmp/gdbserver"
                returncode, stdout, stderr = await self.run_adb_command(
                    ["push", gdbserver_path, dest_path]
                )

                if returncode != 0:
                    logger.error(f"推送gdbserver失败: {stderr}")
                    return False

                # 设置执行权限
                returncode, stdout, stderr = await self.run_adb_command(
                    ["shell", "su", "-c", f"chmod 755 {dest_path}"]
                )

                if returncode != 0:
                    logger.error(f"设置gdbserver权限失败: {stderr}")
                    return False

                # 启动gdbserver
                remote_port = self.remote_port
                cmd = f"su -c '{dest_path} ::{remote_port} --attach {self.process_id}'"

                logger.info(f"启动gdbserver: {cmd}")
                returncode, stdout, stderr = await self.run_adb_command(["shell", cmd], timeout=5)

                # gdbserver会停留在前台，所以这里不检查返回码

                # 设置端口转发
                returncode, stdout, stderr = await self.run_adb_command(
                    ["forward", f"tcp:{remote_port}", f"tcp:{remote_port}"]
                )

                if returncode != 0:
                    logger.error(f"设置端口转发失败: {stderr}")
                    return False

                logger.info(f"已设置端口转发: localhost:{remote_port} -> device:{remote_port}")

                # 等待gdbserver准备好
                await asyncio.sleep(2)

                return True
            logger.warning("设备未root，无法附加到运行中的进程")
            return False
        except Exception as e:
            logger.error(f"设置调试环境时出错: {e}")
            return False

    async def connect_debugger(self) -> bool:
        """连接到调试服务器

        Returns:
            连接是否成功
        """
        try:
            # 初始化GDB包装器
            self.gdb_wrapper = GDBWrapper(
                config={
                    "command_timeout": 60,  # 更长的超时时间
                    "init_commands": [
                        "set architecture arm64",  # 默认架构，稍后可能会更改
                        "set print pretty on",
                        "set print array-indexes on",
                        "set print elements 128",
                    ],
                }
            )

            # 启动GDB
            if not await self.gdb_wrapper.start():
                logger.error("启动GDB失败")
                return False

            # 设置正确的架构
            if self.arch:
                arch_map = {
                    "arm64-v8a": "arm64",
                    "armeabi-v7a": "arm",
                    "x86_64": "i386:x86-64",
                    "x86": "i386",
                }

                gdb_arch = arch_map.get(self.arch, "arm64")
                await self.gdb_wrapper.execute_command(f"set architecture {gdb_arch}")

            # 连接到远程调试服务器
            remote_host = "localhost"
            remote_port = self.remote_port

            logger.info(f"正在连接到远程调试服务器: {remote_host}:{remote_port}")
            output = await self.gdb_wrapper.execute_command(
                f"target remote {remote_host}:{remote_port}"
            )

            # 检查连接是否成功
            if "Remote debugging using" in output and "failed" not in output.lower():
                logger.info("已连接到远程调试服务器")

                # 禁用确认提示
                await self.gdb_wrapper.execute_command("set confirm off")

                return True
            logger.error(f"连接到远程调试服务器失败: {output}")
            return False
        except Exception as e:
            logger.error(f"连接调试器时出错: {e}")
            return False

    async def analyze_runtime(self) -> Dict[str, Any]:
        """分析运行时环境

        Returns:
            分析结果字典
        """
        if not self.gdb_wrapper or not self.process_id:
            logger.error("未连接调试器或未获取进程ID")
            return {}

        try:
            result = {
                "process_id": self.process_id,
                "arch": self.arch,
                "package_name": self.package_name,
            }

            # 获取内存映射
            memory_maps = await self.gdb_wrapper.get_memory_info()
            result["memory_maps"] = memory_maps

            # 获取寄存器值
            registers = await self.gdb_wrapper.get_registers()
            result["registers"] = registers

            # 获取堆栈回溯
            backtrace = await self.gdb_wrapper.get_backtrace()
            result["backtrace"] = backtrace

            # 查找可能的库加载地址
            so_files = {}
            for mm in memory_maps:
                name = mm.get("name", "")
                if name.endswith(".so") and "/system/" not in name:
                    so_name = os.path.basename(name)
                    so_files[so_name] = mm

            result["native_libraries"] = so_files

            logger.info(f"运行时分析完成: 找到 {len(so_files)} 个原生库")
            return result
        except Exception as e:
            logger.error(f"分析运行时环境时出错: {e}")
            return {}

    async def close(self) -> None:
        """清理资源"""
        try:
            # 关闭GDB
            if self.gdb_wrapper:
                await self.gdb_wrapper.close()
                self.gdb_wrapper = None

            # 清理端口转发
            if self.remote_port:
                try:
                    await self.run_adb_command(["forward", "--remove", f"tcp:{self.remote_port}"])
                    logger.info(f"已移除端口转发: tcp:{self.remote_port}")
                except Exception as e:
                    logger.warning(f"移除端口转发时出错: {e}")

            # 清理临时目录
            if self.temp_dir and os.path.exists(self.temp_dir):
                try:
                    shutil.rmtree(self.temp_dir)
                    logger.info(f"已清理临时目录: {self.temp_dir}")
                except Exception as e:
                    logger.warning(f"清理临时目录时出错: {e}")

            logger.info("资源清理完成")
        except Exception as e:
            logger.error(f"清理资源时出错: {e}")

    async def __aenter__(self) -> Any:
        """异步上下文管理器入口"""
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """异步上下文管理器退出"""
        await self.close()
