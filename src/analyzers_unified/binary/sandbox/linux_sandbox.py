#!/usr/bin/env python3
"""
Linux沙箱管理器

提供:
- gVisor (runsc) 集成
- Kata Containers 集成
- 网络隔离管理
- 逃逸检测

作者: Planning Engine v4.0
日期: 2026-02-18
"""

import json
import logging
import os
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class SandboxType(Enum):
    """沙箱类型"""

    GVISOR = "gvisor"
    KATA = "kata"
    NATIVE = "native"


class SandboxStatus(Enum):
    """沙箱状态"""

    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    ERROR = "error"


@dataclass
class SandboxConfig:
    """沙箱配置"""

    sandbox_type: SandboxType = SandboxType.GVISOR

    # gVisor配置
    gvisor_root: str = "/usr/local/runsc"
    gvisor_flags: List[str] = field(
        default_factory=lambda: [
            "--network=hostless",
            "--strace",
            "--log-packets",
        ]
    )

    # Kata配置
    kata_runtime: str = "/usr/bin/kata-runtime"
    kata_config: str = "/usr/share/defaults/kata-containers/configuration.toml"

    # 网络隔离
    enable_network_isolation: bool = True
    isolation_interface: str = "sandbox0"

    # 资源限制
    memory_limit_mb: int = 2048
    cpu_limit: int = 2
    disk_limit_mb: int = 10240

    # 超时
    execution_timeout: int = 300  # 秒

    # 逃逸检测
    enable_escape_detection: bool = True


@dataclass
class SandboxResult:
    """沙箱执行结果"""

    success: bool
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0
    escape_detected: bool = False
    network_events: List[Dict] = field(default_factory=list)
    file_operations: List[Dict] = field(default_factory=list)
    processes: List[Dict] = field(default_factory=list)


class BaseSandboxExecutor:
    """沙箱执行器基类"""

    def __init__(self, config: SandboxConfig) -> None:
        self.config = config
        self.status = SandboxStatus.STOPPED

    def start(self) -> bool:
        """启动沙箱"""
        raise NotImplementedError

    def stop(self) -> bool:
        """停止沙箱"""
        raise NotImplementedError

    def execute(self, command: List[str], timeout: int = 300) -> SandboxResult:
        """执行命令"""
        raise NotImplementedError

    def is_available(self) -> bool:
        """检查是否可用"""
        raise NotImplementedError


class GvisorExecutor(BaseSandboxExecutor):
    """gVisor执行器"""

    def __init__(self, config: SandboxConfig) -> None:
        super().__init__(config)
        self.sandbox_name = f"sentinel-gvisor-{int(time.time())}"

    def is_available(self) -> bool:
        """检查gVisor是否可用"""
        try:
            result = subprocess.run(
                [self.config.gvisor_root, "status"], capture_output=True, timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False

    def start(self) -> bool:
        """启动gVisor沙箱"""
        if not self.is_available():
            logger.error("gVisor not available")
            return False

        try:
            cmd = (
                [
                    self.config.gvisor_root,
                    "run",
                    "--root",
                    self.sandbox_name,
                ]
                + self.config.gvisor_flags
                + ["--", "/bin/sh"]
            )

            # 启动沙箱进程
            self.process = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            self.status = SandboxStatus.RUNNING
            logger.info(f"gVisor sandbox started: {self.sandbox_name}")
            return True

        except Exception as e:
            logger.error(f"Failed to start gVisor: {e}")
            self.status = SandboxStatus.ERROR
            return False

    def stop(self) -> bool:
        """停止gVisor沙箱"""
        try:
            subprocess.run([self.config.gvisor_root, "kill", self.sandbox_name], timeout=10)
            self.status = SandboxStatus.STOPPED
            return True
        except Exception as e:
            logger.error(f"Failed to stop gVisor: {e}")
            return False

    def execute(self, command: List[str], timeout: int = 300) -> SandboxResult:
        """在gVisor中执行命令"""
        start_time = time.time()

        try:
            # 使用runsc执行
            cmd = (
                [
                    self.config.gvisor_root,
                    "run",
                    "--root",
                    self.sandbox_name,
                ]
                + self.config.gvisor_flags
                + ["--"]
                + command
            )

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

            duration = time.time() - start_time

            # 逃逸检测
            escape_detected = self._check_escape(result.stderr)

            return SandboxResult(
                success=result.returncode == 0,
                exit_code=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
                duration=duration,
                escape_detected=escape_detected,
            )

        except subprocess.TimeoutExpired:
            return SandboxResult(
                success=False,
                exit_code=-1,
                stdout="",
                stderr="Execution timeout",
                duration=timeout,
                escape_detected=False,
            )
        except Exception as e:
            return SandboxResult(
                success=False,
                exit_code=-1,
                stdout="",
                stderr=str(e),
                duration=time.time() - start_time,
                escape_detected=False,
            )

    def _check_escape(self, stderr: str) -> bool:
        """检查逃逸尝试"""
        escape_indicators = [
            "escaped",
            " breakout ",
            "cgroup escape",
            "namespace escape",
            "/proc/self/exe",
            "/dev/sd",
            "kvm/nvram",
        ]

        stderr_lower = stderr.lower()
        return any(indicator in stderr_lower for indicator in escape_indicators)


class KataExecutor(BaseSandboxExecutor):
    """Kata Containers执行器"""

    def __init__(self, config: SandboxConfig) -> None:
        super().__init__(config)
        self.container_id = f"sentinel-kata-{int(time.time())}"

    def is_available(self) -> bool:
        """检查Kata是否可用"""
        try:
            result = subprocess.run(
                [self.config.kata_runtime, "--version"], capture_output=True, timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False

    def start(self) -> bool:
        """启动Kata沙箱"""
        if not self.is_available():
            logger.error("Kata runtime not available")
            return False

        try:
            cmd = [
                "docker",
                "run",
                "-d",
                "--runtime",
                self.config.kata_runtime,
                "--name",
                self.container_id,
                "alpine:latest",
                "sleep",
                "infinity",
            ]

            result = subprocess.run(cmd, capture_output=True, timeout=30)

            if result.returncode == 0:
                self.status = SandboxStatus.RUNNING
                logger.info(f"Kata container started: {self.container_id}")
                return True
            return False

        except Exception as e:
            logger.error(f"Failed to start Kata: {e}")
            self.status = SandboxStatus.ERROR
            return False

    def stop(self) -> bool:
        """停止Kata沙箱"""
        try:
            subprocess.run(["docker", "stop", self.container_id], timeout=30)
            subprocess.run(["docker", "rm", "-f", self.container_id], timeout=10)
            self.status = SandboxStatus.STOPPED
            return True
        except Exception as e:
            logger.error(f"Failed to stop Kata: {e}")
            return False

    def execute(self, command: List[str], timeout: int = 300) -> SandboxResult:
        """在Kata中执行命令"""
        start_time = time.time()

        try:
            cmd = ["docker", "exec", self.container_id] + command

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

            duration = time.time() - start_time

            return SandboxResult(
                success=result.returncode == 0,
                exit_code=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
                duration=duration,
                escape_detected=False,
            )

        except Exception as e:
            return SandboxResult(
                success=False,
                exit_code=-1,
                stdout="",
                stderr=str(e),
                duration=time.time() - start_time,
                escape_detected=False,
            )


class NetworkIsolation:
    """网络隔离管理器"""

    def __init__(self, interface: str = "sandbox0") -> None:
        self.interface = interface

    def setup(self) -> bool:
        """设置网络隔离"""
        try:
            # 创建隔离网络
            subprocess.run(["ip", "link", "add", self.interface, "type", "bridge"], check=False)

            # 设置NAT
            subprocess.run(
                ["iptables", "-A", "FORWARD", "-i", self.interface, "-j", "DROP"], check=False
            )

            # DNS sinkhole
            subprocess.run(
                ["iptables", "-A", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "DROP"],
                check=False,
            )

            logger.info(f"Network isolation enabled: {self.interface}")
            return True

        except Exception as e:
            logger.error(f"Failed to setup network isolation: {e}")
            return False

    def teardown(self) -> bool:
        """移除网络隔离"""
        try:
            subprocess.run(["ip", "link", "delete", self.interface], check=False)
            return True
        except Exception:
            return False


class LinuxSandboxManager:
    """Linux沙箱管理器

    统一管理gVisor、Kata Containers和网络隔离。
    """

    def __init__(self, config: Optional[SandboxConfig] = None) -> None:
        self.config = config or SandboxConfig()

        # 选择执行器
        if self.config.sandbox_type == SandboxType.GVISOR:
            self.executor = GvisorExecutor(self.config)
        elif self.config.sandbox_type == SandboxType.KATA:
            self.executor = KataExecutor(self.config)
        else:
            raise ValueError(f"Unsupported sandbox type: {self.config.sandbox_type}")

        # 网络隔离
        self.network = NetworkIsolation(interface=self.config.isolation_interface)

        logger.info(f"LinuxSandboxManager initialized: {self.config.sandbox_type}")

    def analyze_binary(
        self, binary_path: str, args: Optional[List[str]] = None, timeout: Optional[int] = None
    ) -> SandboxResult:
        """分析二进制文件

        Args:
            binary_path: 二进制文件路径
            args: 命令行参数
            timeout: 超时时间(秒)

        Returns:
            SandboxResult分析结果
        """
        timeout = timeout or self.config.execution_timeout
        args = args or []

        # 构建命令
        command = [binary_path] + args

        # 设置网络隔离
        if self.config.enable_network_isolation:
            self.network.setup()

        # 启动沙箱
        if not self.executor.start():
            return SandboxResult(success=False, exit_code=-1, stderr="Failed to start sandbox")

        # 执行分析
        result = self.executor.execute(command, timeout)

        # 清理
        self.executor.stop()

        if self.config.enable_network_isolation:
            self.network.teardown()

        return result

    def check_availability(self) -> Dict[str, bool]:
        """检查各组件可用性

        Returns:
            组件可用性字典
        """
        return {
            "sandbox": self.executor.is_available(),
            "gvisor": self.config.sandbox_type == SandboxType.GVISOR,
            "kata": self.config.sandbox_type == SandboxType.KATA,
            "network": self.config.enable_network_isolation,
        }


# 便捷函数
def create_sandbox_manager(sandbox_type: str = "gvisor", **kwargs: Any) -> LinuxSandboxManager:
    """创建沙箱管理器

    Args:
        sandbox_type: "gvisor" 或 "kata"
        **kwargs: 其他配置参数

    Returns:
        LinuxSandboxManager实例
    """
    sandbox_type_enum = SandboxType.GVISOR if sandbox_type == "gvisor" else SandboxType.KATA
    config = SandboxConfig(sandbox_type=sandbox_type_enum, **kwargs)
    return LinuxSandboxManager(config)
