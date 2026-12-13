"""
AVD管理器
========

管理Android虚拟设备的创建、启动、停止和清理。

主要功能:
- AVD创建和配置
- 设备生命周期管理
- 性能优化和资源控制
- 快照管理和恢复
- 多设备并发管理
"""

import asyncio
import json
import logging
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class AVDState(Enum):
    """AVD状态枚举"""

    CREATED = "created"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"
    ERROR = "error"


@dataclass
class AVDConfig:
    """AVD配置"""

    name: str
    api_level: int = 30  # Android 11
    device_profile: str = "pixel_4"
    ram_size: int = 2048  # MB
    heap_size: int = 512  # MB
    storage_size: str = "2048M"
    gpu_mode: str = "auto"  # auto, host, off
    snapshot: bool = True
    headless: bool = True  # 无界面模式


@dataclass
class AVDInstance:
    """AVD实例信息"""

    name: str
    serial: str
    pid: int
    port: int
    state: AVDState
    config: AVDConfig
    start_time: float


class AVDManager:
    """AVD管理器"""

    def __init__(self, sdk_path: Optional[str] = None, avd_home: Optional[str] = None) -> None:
        """
        初始化AVD管理器

        Args:
            sdk_path: Android SDK路径
            avd_home: AVD存储路径
        """
        self.sdk_path = sdk_path or self._find_android_sdk()
        self.avd_home = avd_home or os.path.expanduser("~/.android/avd")

        # 工具路径
        self.emulator_path = os.path.join(self.sdk_path, "emulator", "emulator")
        self.avdmanager_path = os.path.join(
            self.sdk_path, "cmdline-tools", "latest", "bin", "avdmanager"
        )
        self.adb_path = os.path.join(self.sdk_path, "platform-tools", "adb")

        # 管理状态
        self.instances: Dict[str, AVDInstance] = {}
        self.port_pool = list(range(5554, 5584, 2))  # 模拟器端口池
        self.used_ports = set()

        # 性能配置
        self.max_concurrent_avds = 3
        self.startup_timeout = 300  # 5分钟

        # 确保工具存在
        self._verify_tools()

    def _find_android_sdk(self) -> str:
        """查找Android SDK路径"""
        # 尝试常见位置
        possible_paths = [
            os.environ.get("ANDROID_SDK_ROOT"),
            os.environ.get("ANDROID_HOME"),
            os.path.expanduser("~/Library/Android/sdk"),  # macOS
            os.path.expanduser("~/Android/Sdk"),  # Linux
            "C:\\Users\\%USERNAME%\\AppData\\Local\\Android\\Sdk",  # Windows
        ]

        for path in possible_paths:
            if path and os.path.exists(path):
                logger.info(f"Found Android SDK at: {path}")
                return path

        raise RuntimeError(
            "Android SDK not found. Please set ANDROID_SDK_ROOT environment variable."
        )

    def _verify_tools(self) -> None:
        """验证必要工具是否存在"""
        tools = {
            "emulator": self.emulator_path,
            "avdmanager": self.avdmanager_path,
            "adb": self.adb_path,
        }

        missing = []
        for tool, path in tools.items():
            if not os.path.exists(path):
                missing.append(tool)

        if missing:
            raise RuntimeError(
                f"Missing Android tools: {', '.join(missing)}. Please install Android SDK."
            )

    async def create_avd(self, config: AVDConfig) -> bool:
        """
        创建AVD

        Args:
            config: AVD配置

        Returns:
            是否创建成功
        """
        logger.info(f"Creating AVD: {config.name}")

        # 检查是否已存在
        if await self.avd_exists(config.name):
            logger.warning(f"AVD {config.name} already exists")
            return True

        # 构建创建命令
        cmd = [
            self.avdmanager_path,
            "create",
            "avd",
            "-n",
            config.name,
            "-k",
            f"system-images;android-{config.api_level};google_apis;x86_64",
            "-d",
            config.device_profile,
            "-c",
            config.storage_size,
            "--force",
        ]

        try:
            # 执行创建
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            # 自动回答yes
            stdout, stderr = await process.communicate(input=b"no\n")

            if process.returncode == 0:
                # 配置AVD属性
                await self._configure_avd(config)
                logger.info(f"AVD {config.name} created successfully")
                return True
            logger.error(f"Failed to create AVD: {stderr.decode()}")
            return False

        except Exception as e:
            logger.error(f"Error creating AVD: {e}")
            return False

    async def _configure_avd(self, config: AVDConfig) -> None:
        """配置AVD属性"""
        config_ini_path = os.path.join(self.avd_home, f"{config.name}.avd", "config.ini")

        if not os.path.exists(config_ini_path):
            logger.warning(f"Config file not found: {config_ini_path}")
            return

        # 读取现有配置
        with open(config_ini_path, encoding="utf-8") as f:
            lines = f.readlines()

        # 更新配置
        config_updates = {
            "hw.ramSize": str(config.ram_size),
            "vm.heapSize": str(config.heap_size),
            "hw.gpu.enabled": "yes" if config.gpu_mode != "off" else "no",
            "hw.gpu.mode": config.gpu_mode,
            "hw.keyboard": "yes",
            "hw.mainKeys": "yes",
            "showDeviceFrame": "no" if config.headless else "yes",
            "skin.dynamic": "yes",
            "fastboot.forceChosenSnapshotBoot": "yes" if config.snapshot else "no",
        }

        # 应用更新
        updated_lines = []
        updated_keys = set()

        for line in lines:
            if "=" in line:
                key = line.split("=")[0].strip()
                if key in config_updates:
                    updated_lines.append(f"{key}={config_updates[key]}\n")
                    updated_keys.add(key)
                else:
                    updated_lines.append(line)
            else:
                updated_lines.append(line)

        # 添加新配置
        for key, value in config_updates.items():
            if key not in updated_keys:
                updated_lines.append(f"{key}={value}\n")

        # 写回配置
        with open(config_ini_path, "w", encoding="utf-8") as f:
            f.writelines(updated_lines)

        logger.info(f"AVD {config.name} configured")

    async def avd_exists(self, name: str) -> bool:
        """检查AVD是否存在"""
        cmd = [self.avdmanager_path, "list", "avd"]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()
            output = stdout.decode()

            return f"Name: {name}" in output

        except Exception as e:
            logger.error(f"Error checking AVD existence: {e}")
            return False

    async def start_avd(
        self, name: str, snapshot_name: Optional[str] = None
    ) -> Optional[AVDInstance]:
        """
        启动AVD

        Args:
            name: AVD名称
            snapshot_name: 要加载的快照名称

        Returns:
            AVD实例信息
        """
        logger.info(f"Starting AVD: {name}")

        # 检查是否已在运行
        if name in self.instances and self.instances[name].state == AVDState.RUNNING:
            logger.warning(f"AVD {name} is already running")
            return self.instances[name]

        # 分配端口
        port = self._allocate_port()
        if not port:
            logger.error("No available ports for AVD")
            return None

        # 构建启动命令
        cmd = [
            self.emulator_path,
            "-avd",
            name,
            "-port",
            str(port),
            "-no-audio",
            "-no-window" if self._get_avd_config(name).headless else "",
            "-gpu",
            self._get_avd_config(name).gpu_mode,
        ]

        # 添加快照参数
        if snapshot_name:
            cmd.extend(["-snapshot", snapshot_name])

        # 过滤空参数
        cmd = [arg for arg in cmd if arg]

        try:
            # 启动模拟器进程
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            # 创建实例信息
            instance = AVDInstance(
                name=name,
                serial=f"emulator-{port}",
                pid=process.pid,
                port=port,
                state=AVDState.STARTING,
                config=self._get_avd_config(name),
                start_time=time.time(),
            )

            self.instances[name] = instance

            # 等待设备就绪
            if await self._wait_for_device(instance):
                instance.state = AVDState.RUNNING
                logger.info(f"AVD {name} started successfully on port {port}")
                return instance
            await self.stop_avd(name)
            return None

        except Exception as e:
            logger.error(f"Error starting AVD: {e}")
            self._release_port(port)
            return None

    async def _wait_for_device(self, instance: AVDInstance) -> bool:
        """等待设备就绪"""
        logger.info(f"Waiting for device {instance.serial} to be ready...")

        start_time = time.time()

        while time.time() - start_time < self.startup_timeout:
            # 检查adb设备列表
            cmd = [self.adb_path, "devices"]

            try:
                process = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                )

                stdout, _ = await process.communicate()
                output = stdout.decode()

                # 检查设备是否在线
                if f"{instance.serial}\tdevice" in output:
                    # 等待boot完成
                    boot_cmd = [
                        self.adb_path,
                        "-s",
                        instance.serial,
                        "shell",
                        "getprop",
                        "sys.boot_completed",
                    ]
                    boot_process = await asyncio.create_subprocess_exec(
                        *boot_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
                    )

                    boot_stdout, _ = await boot_process.communicate()

                    if boot_stdout.decode().strip() == "1":
                        logger.info(f"Device {instance.serial} is ready")
                        return True

            except Exception as e:
                logger.debug(f"Error checking device status: {e}")

            await asyncio.sleep(2)

        logger.error(f"Device {instance.serial} failed to start within timeout")
        return False

    async def stop_avd(self, name: str) -> None:
        """停止AVD"""
        if name not in self.instances:
            logger.warning(f"AVD {name} is not running")
            return

        instance = self.instances[name]
        logger.info(f"Stopping AVD: {name}")

        try:
            # 通过adb关闭模拟器
            cmd = [self.adb_path, "-s", instance.serial, "emu", "kill"]
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            await process.communicate()

            # 等待进程结束
            await asyncio.sleep(2)

            # 释放资源
            self._release_port(instance.port)
            del self.instances[name]

            logger.info(f"AVD {name} stopped")

        except Exception as e:
            logger.error(f"Error stopping AVD: {e}")

    async def create_snapshot(self, name: str, snapshot_name: str) -> bool:
        """创建AVD快照"""
        if name not in self.instances or self.instances[name].state != AVDState.RUNNING:
            logger.error(f"AVD {name} is not running")
            return False

        instance = self.instances[name]
        logger.info(f"Creating snapshot {snapshot_name} for AVD {name}")

        try:
            # 通过adb创建快照
            cmd = [
                self.adb_path,
                "-s",
                instance.serial,
                "emu",
                "avd",
                "snapshot",
                "save",
                snapshot_name,
            ]
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            if process.returncode == 0:
                logger.info(f"Snapshot {snapshot_name} created successfully")
                return True
            logger.error(f"Failed to create snapshot: {stderr.decode()}")
            return False

        except Exception as e:
            logger.error(f"Error creating snapshot: {e}")
            return False

    async def delete_avd(self, name: str) -> None:
        """删除AVD"""
        # 确保AVD已停止
        if name in self.instances:
            await self.stop_avd(name)

        logger.info(f"Deleting AVD: {name}")

        cmd = [self.avdmanager_path, "delete", "avd", "-n", name]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            if process.returncode == 0:
                logger.info(f"AVD {name} deleted successfully")
            else:
                logger.error(f"Failed to delete AVD: {stderr.decode()}")

        except Exception as e:
            logger.error(f"Error deleting AVD: {e}")

    async def list_avds(self) -> List[str]:
        """列出所有AVD"""
        cmd = [self.avdmanager_path, "list", "avd"]

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()
            output = stdout.decode()

            # 解析AVD列表
            avds = []
            for line in output.split("\n"):
                if line.strip().startswith("Name:"):
                    avd_name = line.split(":", 1)[1].strip()
                    avds.append(avd_name)

            return avds

        except Exception as e:
            logger.error(f"Error listing AVDs: {e}")
            return []

    def _allocate_port(self) -> Optional[int]:
        """分配可用端口"""
        available_ports = set(self.port_pool) - self.used_ports

        if not available_ports:
            return None

        port = min(available_ports)
        self.used_ports.add(port)
        return port

    def _release_port(self, port: int) -> None:
        """释放端口"""
        self.used_ports.discard(port)

    def _get_avd_config(self, name: str) -> AVDConfig:
        """获取AVD配置"""
        # 从实例获取或创建默认配置
        if name in self.instances:
            return self.instances[name].config

        return AVDConfig(name=name)

    async def cleanup_all(self) -> None:
        """清理所有运行中的AVD"""
        logger.info("Cleaning up all running AVDs")

        avd_names = list(self.instances.keys())
        for name in avd_names:
            await self.stop_avd(name)

    async def get_device_info(self, name: str) -> Optional[Dict[str, Any]]:
        """获取设备信息"""
        if name not in self.instances or self.instances[name].state != AVDState.RUNNING:
            return None

        instance = self.instances[name]

        try:
            # 获取设备属性
            props_cmd = [self.adb_path, "-s", instance.serial, "shell", "getprop"]
            process = await asyncio.create_subprocess_exec(
                *props_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, _ = await process.communicate()

            # 解析属性
            props = {}
            for line in stdout.decode().split("\n"):
                if ":" in line:
                    parts = line.strip().split(":", 1)
                    if len(parts) == 2:
                        key = parts[0].strip().strip("[]")
                        value = parts[1].strip().strip("[]")
                        props[key] = value

            # 构建设备信息
            device_info = {
                "serial": instance.serial,
                "name": instance.name,
                "state": instance.state.value,
                "port": instance.port,
                "api_level": props.get("ro.build.version.sdk", "unknown"),
                "android_version": props.get("ro.build.version.release", "unknown"),
                "model": props.get("ro.product.model", "unknown"),
                "manufacturer": props.get("ro.product.manufacturer", "unknown"),
                "architecture": props.get("ro.product.cpu.abi", "unknown"),
                "memory": instance.config.ram_size,
                "uptime": time.time() - instance.start_time,
            }

            return device_info

        except Exception as e:
            logger.error(f"Error getting device info: {e}")
            return None

    async def execute_adb_command(self, name: str, command: List[str]) -> Tuple[bool, str, str]:
        """
        在AVD上执行ADB命令

        Args:
            name: AVD名称
            command: ADB命令参数列表

        Returns:
            (成功标志, stdout, stderr)
        """
        if name not in self.instances or self.instances[name].state != AVDState.RUNNING:
            return False, "", "AVD is not running"

        instance = self.instances[name]

        try:
            # 构建完整命令
            full_cmd = [self.adb_path, "-s", instance.serial] + command

            process = await asyncio.create_subprocess_exec(
                *full_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            return process.returncode == 0, stdout.decode(), stderr.decode()

        except Exception as e:
            return False, "", str(e)
