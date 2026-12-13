#!/usr/bin/env python3
"""
iOS设备连接器

负责与实际iOS设备通信，支持应用部署和运行时分析。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional


# 配置日志
logger = logging.getLogger(__name__)


class DeviceConnector:
    """iOS设备连接器，用于与实际设备通信"""

    def __init__(self) -> None:
        """初始化设备连接器"""
        self.connected_devices = {}  # 已连接的设备

    def list_devices(self) -> Any:
        """
        列出已连接的设备

        返回:
            list: 设备列表
        """
        logger.info("列出已连接的iOS设备")

        devices = []

        try:
            # 使用libimobiledevice工具列出设备
            cmd = ["idevice_id", "-l"]
            try:
                output = subprocess.check_output(cmd).decode("utf-8")

                # 解析输出
                for line in output.strip().split("\n"):
                    if line:
                        devices.append(line.strip())

                logger.info(f"找到 {len(devices)} 个已连接的设备")

            except FileNotFoundError:
                logger.warning("idevice_id命令不可用，尝试使用instruments")

                # 尝试使用instruments工具
                cmd = ["instruments", "-s", "devices"]
                output = subprocess.check_output(cmd).decode("utf-8")

                # 解析输出
                for line in output.strip().split("\n"):
                    match = re.search(r"([\w\-]+)\s+\((\d+\.\d+)\)\s+\[([a-f0-9]+)\]", line)
                    if match:
                        device_name = match.group(1)
                        ios_version = match.group(2)
                        device_id = match.group(3)

                        devices.append(device_id)
                        self.connected_devices[device_id] = {
                            "name": device_name,
                            "ios_version": ios_version,
                        }

                logger.info(f"找到 {len(devices)} 个已连接的设备")

            return devices

        except Exception as e:
            logger.error(f"列出设备时出错: {e}")
            return []

    def connect_device(self, device_id: Any) -> bool:
        """
        连接设备

        参数:
            device_id (str): 设备标识符

        返回:
            boolean: 是否成功
        """
        if not device_id:
            logger.warning("设备标识符无效")
            return False

        logger.info(f"连接设备: {device_id}")

        try:
            # 检查设备是否已连接
            connected_devices = self.list_devices()
            if device_id not in connected_devices:
                logger.warning(f"设备 {device_id} 未连接")
                return False

            # 获取设备信息
            cmd = ["ideviceinfo", "-u", device_id]
            try:
                output = subprocess.check_output(cmd).decode("utf-8")

                # 解析设备信息
                device_info = {}
                for line in output.strip().split("\n"):
                    if ":" in line:
                        key, value = line.split(":", 1)
                        device_info[key.strip()] = value.strip()

                # 保存设备信息
                self.connected_devices[device_id] = device_info

                logger.info(f"设备 {device_id} 已连接")
                return True

            except FileNotFoundError:
                logger.warning("ideviceinfo命令不可用")

                # 如果设备已在列表中，标记为已连接
                if device_id in self.connected_devices:
                    logger.info(f"设备 {device_id} 已连接")
                    return True
                logger.warning(f"无法获取设备 {device_id} 的信息")
                return False

        except Exception as e:
            logger.error(f"连接设备时出错: {e}")
            return False

    def install_app(self, device_id: Any, app_path: Any) -> bool:
        """
        在设备上安装应用

        参数:
            device_id (str): 设备标识符
            app_path (str): 应用路径

        返回:
            boolean: 是否成功
        """
        if not device_id or not app_path:
            logger.warning("设备标识符或应用路径无效")
            return False

        if not os.path.exists(app_path):
            logger.warning(f"应用路径不存在: {app_path}")
            return False

        logger.info(f"在设备 {device_id} 上安装应用: {app_path}")

        try:
            # 使用ios-deploy安装应用
            cmd = ["ios-deploy", "--id", device_id, "--bundle", app_path]
            subprocess.check_call(cmd)

            logger.info("应用安装成功")
            return True

        except FileNotFoundError:
            logger.warning("ios-deploy命令不可用")
            return False

        except Exception as e:
            logger.error(f"安装应用时出错: {e}")
            return False

    def launch_app(self, device_id: Any, bundle_id: Any) -> Optional[str]:
        """
        启动应用

        参数:
            device_id (str): 设备标识符
            bundle_id (str): 应用Bundle ID

        返回:
            str: 进程ID
        """
        if not device_id or not bundle_id:
            logger.warning("设备标识符或Bundle ID无效")
            return None

        logger.info(f"在设备 {device_id} 上启动应用: {bundle_id}")

        try:
            # 使用ios-deploy启动应用
            cmd = [
                "ios-deploy",
                "--id",
                device_id,
                "--bundle_id",
                bundle_id,
                "--noinstall",
                "--debug",
            ]
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            # 等待应用启动
            time.sleep(2)

            # 尝试获取进程ID
            try:
                # 使用idevicedebug获取进程信息
                debug_cmd = ["idevicedebug", "-u", device_id, "ps"]
                output = subprocess.check_output(debug_cmd).decode("utf-8")

                # 查找应用进程
                for line in output.strip().split("\n"):
                    if bundle_id in line:
                        parts = line.strip().split()
                        if parts:
                            process_id = parts[0]
                            logger.info(f"应用启动成功，进程ID: {process_id}")
                            return process_id

                logger.warning(f"无法找到应用 {bundle_id} 的进程ID")
                return None

            except (FileNotFoundError, subprocess.CalledProcessError):
                logger.warning("无法获取进程ID，但应用可能已启动")
                return "unknown"

        except FileNotFoundError:
            logger.warning("ios-deploy命令不可用")
            return None

        except Exception as e:
            logger.error(f"启动应用时出错: {e}")
            return None

    def get_device_logs(self, device_id: Any) -> str:
        """
        获取设备日志

        参数:
            device_id (str): 设备标识符

        返回:
            str: 日志内容
        """
        if not device_id:
            logger.warning("设备标识符无效")
            return ""

        logger.info(f"获取设备 {device_id} 的日志")

        try:
            # 使用idevicesyslog获取系统日志
            cmd = ["idevicesyslog", "-u", device_id]
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            # 读取10秒的日志
            start_time = time.time()
            logs = []

            while time.time() - start_time < 10:
                line = process.stdout.readline().decode("utf-8", errors="ignore")
                if line:
                    logs.append(line)
                else:
                    break

            # 终止进程
            process.terminate()

            return "".join(logs)

        except FileNotFoundError:
            logger.warning("idevicesyslog命令不可用")
            return ""

        except Exception as e:
            logger.error(f"获取设备日志时出错: {e}")
            return ""

    def take_screenshot(self, device_id: Any, output_path: Optional[Any] = None) -> None:
        """
        获取设备截图

        参数:
            device_id (str): 设备标识符
            output_path (str): 输出路径，如果为None则使用临时文件

        返回:
            str: 截图文件路径
        """
        if not device_id:
            logger.warning("设备标识符无效")
            return None

        if not output_path:
            output_path = f"screenshot_{device_id}_{int(time.time())}.png"

        logger.info(f"获取设备 {device_id} 的截图: {output_path}")

        try:
            # 使用idevicescreenshot获取截图
            cmd = ["idevicescreenshot", "-u", device_id, output_path]
            subprocess.check_call(cmd)

            logger.info(f"截图保存到: {output_path}")
            return output_path

        except FileNotFoundError:
            logger.warning("idevicescreenshot命令不可用")
            return None

        except Exception as e:
            logger.error(f"获取设备截图时出错: {e}")
            return None

    def cleanup(self) -> None:
        """清理资源"""
        logger.info("清理设备连接资源")

        # 清空连接的设备列表
        self.connected_devices = {}
