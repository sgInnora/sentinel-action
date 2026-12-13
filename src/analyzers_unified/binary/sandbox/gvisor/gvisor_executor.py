#!/usr/bin/env python3
"""
gVisor 沙箱执行器

提供 gVisor (runsc) 运行时封装，用于安全隔离执行Linux二进制文件。

功能:
- runsc 生命周期管理
- 容器配置
- 网络隔离
- 资源限制
- 逃逸检测集成

作者: Planning Engine v4.0
日期: 2026-02-18
"""

import asyncio
import json
import logging
import os
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)


class SandboxState(Enum):
    """沙箱状态"""

    CREATED = "created"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


@dataclass
class GvisorConfig:
    """gVisor配置"""

    # 运行时配置
    runsc_path: str = "/usr/local/bin/runsc"
    containerd_root: str = "/run/containerd"

    # 网络配置
    network_mode: str = "none"  # none, nat, bridge
    port_map: Dict[int, int] = field(default_factory=dict)

    # 资源限制
    memory_limit: str = "512m"
    cpu_shares: int = 1024
    max_pids: int = 512

    # 安全配置
    readonly: bool = True
    networkless: bool = True
    hostile: bool = True  # 恶意样本模式

    # 日志
    log_path: str = "/var/log/sentinel/gvisor"
    log_level: str = "debug"


@dataclass
class SandboxResult:
    """沙箱执行结果"""

    state: SandboxState
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    duration_ms: float = 0.0
    events: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None


class GvisorExecutor:
    """gVisor 沙箱执行器

    使用 runsc 运行时执行二进制文件，提供强隔离。
    """

    def __init__(self, config: Optional[GvisorConfig] = None) -> None:
        """初始化gVisor执行器

        Args:
            config: gVisor配置
        """
        self.config = config or GvisorConfig()
        self._container_id: Optional[str] = None
        self._state = SandboxState.CREATED

        # 确保日志目录存在
        Path(self.config.log_path).mkdir(parents=True, exist_ok=True)

        logger.info(f"GvisorExecutor initialized: {self.config}")

    @property
    def is_available(self) -> bool:
        """检查gVisor是否可用"""
        try:
            result = subprocess.run(
                [self.config.runsc_path, "--version"], capture_output=True, timeout=5
            )
            return result.returncode == 0
        except Exception:
            return False

    @property
    def container_id(self) -> str:
        """获取容器ID"""
        if self._container_id is None:
            import uuid

            self._container_id = f"sentinel-{uuid.uuid4().hex[:12]}"
        return self._container_id

    async def create_container(self, rootfs: str) -> bool:
        """创建容器

        Args:
            rootfs: 根文件系统路径

        Returns:
            是否成功
        """
        try:
            # 准备配置
            config_file = await self._generate_config(rootfs)

            # 创建容器
            cmd = [
                self.config.runsc,
                "create",
                "--container",
                self.container_id,
                "--config",
                config_file,
                rootfs,
            ]

            result = await self._run_command(cmd)

            if result.returncode == 0:
                self._state = SandboxState.CREATED
                logger.info(f"Container created: {self.container_id}")
                return True

            logger.error(f"Failed to create container: {result.stderr}")
            return False

        except Exception as e:
            logger.error(f"Error creating container: {e}")
            self._state = SandboxState.ERROR
            return False

    async def run(
        self, command: List[str], timeout: int = 300, capture_output: bool = True
    ) -> SandboxResult:
        """在沙箱中运行命令

        Args:
            command: 要执行的命令
            timeout: 超时时间(秒)
            capture_output: 是否捕获输出

        Returns:
            执行结果
        """
        start_time = time.time()

        try:
            # 构建runsc命令
            cmd = [self.config.runsc_path, "run", "--container", self.container_id]

            if capture_output:
                cmd.append("--capture")

            # 添加日志
            cmd.extend(
                [
                    "--log",
                    f"{self.config.log_path}/{self.container_id}.log",
                    "--log-level",
                    self.config.log_level,
                ]
            )

            cmd.extend(command)

            # 执行
            result = await self._run_command(cmd, timeout=timeout)

            duration_ms = (time.time() - start_time) * 1000

            # 检查退出码
            if result.returncode == 0:
                self._state = SandboxState.STOPPED
                exit_code = 0
            elif result.returncode == -9:
                # 超时
                self._state = SandboxState.ERROR
                exit_code = -9
            else:
                self._state = SandboxState.STOPPED
                exit_code = result.returncode

            return SandboxResult(
                state=self._state,
                exit_code=exit_code,
                stdout=result.stdout,
                stderr=result.stderr,
                duration_ms=duration_ms,
            )

        except TimeoutError:
            duration_ms = (time.time() - start_time) * 1000
            self._state = SandboxState.ERROR

            # 尝试停止容器
            await self.stop()

            return SandboxResult(
                state=SandboxState.ERROR,
                exit_code=-9,
                error="Execution timeout",
                duration_ms=duration_ms,
            )

        except Exception as e:
            duration_ms = (time.time() - start_time) * 1000
            logger.error(f"Error running command: {e}")

            return SandboxResult(state=SandboxState.ERROR, error=str(e), duration_ms=duration_ms)

    async def stop(self) -> bool:
        """停止容器"""
        try:
            cmd = [self.config.runsc_path, "kill", "--container", self.container_id, "--all"]

            result = await self._run_command(cmd)

            # 也删除容器
            await self.delete()

            self._state = SandboxState.STOPPED
            return result.returncode == 0

        except Exception as e:
            logger.error(f"Error stopping container: {e}")
            return False

    async def delete(self) -> bool:
        """删除容器"""
        try:
            cmd = [self.config.runsc_path, "delete", "--container", self.container_id]

            result = await self._run_command(cmd)

            self._container_id = None
            self._state = SandboxState.CREATED

            return result.returncode == 0

        except Exception as e:
            logger.error(f"Error deleting container: {e}")
            return False

    async def _generate_config(self, rootfs: str) -> str:
        """生成runsc配置文件"""
        config = {
            "hostname": self.container_id,
            "readonly": self.config.readonly,
            "network": {"none": self.config.networkless},
            "resources": {
                "memory": self.config.memory_limit,
                "cpu": {"shares": self.config.cpu_shares},
                "max_pids": self.config.max_pids,
            },
            "host": {"hostname": self.container_id},
            "process": {"terminal": False, "cwd": "/", "env": []},
        }

        # 写入配置文件
        config_path = f"/tmp/sentinel-gvisor-{self.container_id}.json"

        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)

        return config_path

    async def _run_command(self, cmd: List[str], timeout: int = 300) -> subprocess.CompletedProcess:
        """运行命令"""
        process = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )

        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)

            return subprocess.CompletedProcess(
                args=cmd,
                returncode=process.returncode,
                stdout=stdout.decode() if stdout else "",
                stderr=stderr.decode() if stderr else "",
            )

        except TimeoutError:
            process.kill()
            await process.wait()
            raise

    def get_stats(self) -> Dict[str, Any]:
        """获取沙箱统计"""
        return {
            "container_id": self.container_id,
            "state": self._state.value,
            "config": {
                "memory_limit": self.config.memory_limit,
                "network_mode": self.config.network_mode,
                "readonly": self.config.readonly,
            },
        }


# 便捷函数
def create_gvisor_executor(
    runsc_path: str = "/usr/local/bin/runsc", memory_limit: str = "512m", networkless: bool = True
) -> GvisorExecutor:
    """创建gVisor执行器"""
    config = GvisorConfig(
        runsc_path=runsc_path, memory_limit=memory_limit, networkless=networkless, hostile=True
    )
    return GvisorExecutor(config)
