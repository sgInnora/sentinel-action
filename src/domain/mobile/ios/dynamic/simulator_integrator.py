#!/usr/bin/env python3
"""
iOS模拟器集成器

负责与iOS模拟器集成，实现自动化运行和测试。

作者: Claude
日期: 2025年4月19日
版本: 0.1.0
"""

import logging
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


# 配置日志
logger = logging.getLogger(__name__)


class SimulatorIntegrator:
    """iOS模拟器集成器，用于动态分析"""

    def __init__(self) -> None:
        """初始化模拟器集成器"""
        self.active_simulators = {}  # 活动的模拟器实例

    def start_simulator(self, device_type: str = "iPhone 14", os_version: str = "latest") -> None:
        """
        启动模拟器

        参数:
            device_type (str): 设备类型
            os_version (str): 操作系统版本

        返回:
            str: 模拟器标识符
        """
        logger.info(f"启动模拟器: {device_type}, OS版本: {os_version}")

        try:
            # 获取可用的设备类型和运行时
            device_id = self._get_simulator_id(device_type, os_version)

            if not device_id:
                logger.warning(f"找不到匹配的模拟器: {device_type}, OS版本: {os_version}")
                return None

            # 启动模拟器
            cmd = ["xcrun", "simctl", "boot", device_id]
            subprocess.check_call(cmd)

            # 等待模拟器启动
            time.sleep(3)

            # 启动Simulator.app显示模拟器界面
            cmd = ["open", "-a", "Simulator", "--args", "-CurrentDeviceUDID", device_id]
            subprocess.check_call(cmd)

            # 等待模拟器界面加载
            time.sleep(5)

            # 记录活动的模拟器
            self.active_simulators[device_id] = {
                "device_type": device_type,
                "os_version": os_version,
            }

            return device_id

        except Exception as e:
            logger.error(f"启动模拟器时出错: {e}")
            return None

    def _get_simulator_id(self, device_type: Any, os_version: Any) -> None:
        """获取模拟器标识符"""
        try:
            # 获取所有可用的设备
            cmd = ["xcrun", "simctl", "list", "devices", "available", "--json"]
            output = subprocess.check_output(cmd).decode("utf-8")

            # 解析JSON输出
            import json

            devices_data = json.loads(output)

            # 搜索匹配的设备
            if os_version == "latest":
                # 查找最新的运行时
                runtimes = list(devices_data["devices"].keys())
                runtimes.sort(reverse=True)

                for runtime in runtimes:
                    if "iOS" in runtime:
                        devices = devices_data["devices"][runtime]

                        for device in devices:
                            if device_type in device["name"]:
                                return device["udid"]
            else:
                # 查找指定运行时的设备
                for runtime, devices in devices_data["devices"].items():
                    if os_version in runtime:
                        for device in devices:
                            if device_type in device["name"]:
                                return device["udid"]

            # 如果找不到匹配的设备，返回None
            return None

        except Exception as e:
            logger.error(f"获取模拟器标识符时出错: {e}")
            return None

    def install_app(self, simulator_id: Any, app_path: Any) -> bool:
        """
        在模拟器上安装应用

        参数:
            simulator_id (str): 模拟器标识符
            app_path (str): 应用路径

        返回:
            boolean: 是否成功
        """
        if not simulator_id or not app_path:
            logger.warning("模拟器标识符或应用路径无效")
            return False

        if not os.path.exists(app_path):
            logger.warning(f"应用路径不存在: {app_path}")
            return False

        logger.info(f"在模拟器 {simulator_id} 上安装应用: {app_path}")

        try:
            # 检查模拟器状态
            cmd = ["xcrun", "simctl", "list", "devices"]
            output = subprocess.check_output(cmd).decode("utf-8")

            if simulator_id not in output:
                logger.warning(f"找不到模拟器: {simulator_id}")
                return False

            # 安装应用
            cmd = ["xcrun", "simctl", "install", simulator_id, app_path]
            subprocess.check_call(cmd)

            logger.info("应用安装成功")
            return True

        except Exception as e:
            logger.error(f"安装应用时出错: {e}")
            return False

    def launch_app(self, simulator_id: Any, bundle_id: Any) -> None:
        """
        启动应用

        参数:
            simulator_id (str): 模拟器标识符
            bundle_id (str): 应用Bundle ID

        返回:
            str: 进程ID
        """
        if not simulator_id or not bundle_id:
            logger.warning("模拟器标识符或Bundle ID无效")
            return None

        logger.info(f"在模拟器 {simulator_id} 上启动应用: {bundle_id}")

        try:
            # 启动应用
            cmd = ["xcrun", "simctl", "launch", simulator_id, bundle_id]
            output = subprocess.check_output(cmd).decode("utf-8")

            # 解析进程ID
            match = re.search(r"([0-9]+)", output)
            if match:
                process_id = match.group(1)
                logger.info(f"应用启动成功，进程ID: {process_id}")
                return process_id
            logger.warning("无法获取进程ID")
            return None

        except Exception as e:
            logger.error(f"启动应用时出错: {e}")
            return None

    def get_system_logs(self, simulator_id: Any) -> str:
        """
        获取系统日志

        参数:
            simulator_id (str): 模拟器标识符

        返回:
            str: 日志内容
        """
        if not simulator_id:
            logger.warning("模拟器标识符无效")
            return ""

        logger.info(f"获取模拟器 {simulator_id} 的系统日志")

        try:
            # 获取系统日志
            cmd = [
                "xcrun",
                "simctl",
                "spawn",
                simulator_id,
                "log",
                "show",
                "--style",
                "syslog",
                "--predicate",
                "processImagePath contains 'CoreSimulator'",
            ]
            output = subprocess.check_output(cmd, timeout=10).decode("utf-8")

            return output

        except Exception as e:
            logger.error(f"获取系统日志时出错: {e}")
            return ""

    def terminate_app(self, simulator_id: Any, bundle_id: Any) -> bool:
        """
        终止应用

        参数:
            simulator_id (str): 模拟器标识符
            bundle_id (str): 应用Bundle ID

        返回:
            boolean: 是否成功
        """
        if not simulator_id or not bundle_id:
            logger.warning("模拟器标识符或Bundle ID无效")
            return False

        logger.info(f"终止模拟器 {simulator_id} 上的应用: {bundle_id}")

        try:
            # 终止应用
            cmd = ["xcrun", "simctl", "terminate", simulator_id, bundle_id]
            subprocess.check_call(cmd)

            logger.info("应用已终止")
            return True

        except Exception as e:
            logger.error(f"终止应用时出错: {e}")
            return False

    def shutdown_simulator(self, simulator_id: Any) -> bool:
        """
        关闭模拟器

        参数:
            simulator_id (str): 模拟器标识符

        返回:
            boolean: 是否成功
        """
        if not simulator_id:
            logger.warning("模拟器标识符无效")
            return False

        logger.info(f"关闭模拟器: {simulator_id}")

        try:
            # 关闭模拟器
            cmd = ["xcrun", "simctl", "shutdown", simulator_id]
            subprocess.check_call(cmd)

            # 从活动模拟器列表中移除
            if simulator_id in self.active_simulators:
                del self.active_simulators[simulator_id]

            logger.info("模拟器已关闭")
            return True

        except Exception as e:
            logger.error(f"关闭模拟器时出错: {e}")
            return False

    def cleanup(self) -> None:
        """清理资源"""
        logger.info("清理模拟器资源")

        # 关闭所有活动的模拟器
        for simulator_id in list(self.active_simulators.keys()):
            self.shutdown_simulator(simulator_id)
