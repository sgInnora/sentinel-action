#!/usr/bin/env python3
"""
Android Emulator管理器

提供:
- Emulator生命周期管理
- ADB命令封装
- Hook模板引擎
- Frida集成

作者: Planning Engine v4.0
日期: 2026-02-18
"""

import logging
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class EmulatorStatus(Enum):
    """模拟器状态"""

    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"
    BOOTING = "booting"
    READY = "ready"
    ERROR = "error"


@dataclass
class EmulatorConfig:
    """模拟器配置 (针对逆向工程优化)"""

    # AVD配置
    avd_name: str = "sentinel_test"
    api_level: int = 33
    abi: str = "arm64-v8a"

    # 资源限制 (逆向分析需要更多资源)
    memory_mb: int = 6144
    heap_mb: int = 512
    cpu_cores: int = 6

    # 屏幕 (Pixel 6 profile)
    screen_width: int = 1080
    screen_height: int = 2400
    dpi: int = 420

    # 网络
    internet_enabled: bool = True
    proxy: Optional[str] = None

    # 超时
    boot_timeout: int = 120  # 秒
    operation_timeout: int = 30

    # stnel配置 (禁止使用原版frida)
    stnel_enabled: bool = True
    stnel_port: int = 43829


@dataclass
class EmulatorResult:
    """模拟器执行结果"""

    success: bool
    output: str = ""
    error: str = ""
    duration: float = 0.0


class ADBController:
    """ADB控制器"""

    def __init__(self, device_serial: Optional[str] = None) -> None:
        self.device_serial = device_serial

    def _run(self, args: List[str], timeout: int = 30) -> tuple:
        """执行ADB命令"""
        cmd = ["adb"]
        if self.device_serial:
            cmd.extend(["-s", self.device_serial])
        cmd.extend(args)

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return -1, "", "Command timeout"

    def devices(self) -> List[Dict[str, str]]:
        """获取设备列表"""
        code, stdout, _ = self._run(["devices", "-l"])
        if code != 0:
            return []

        devices = []
        for line in stdout.split("\n")[1:]:
            if line.strip():
                parts = line.split()
                if len(parts) >= 2:
                    devices.append({"serial": parts[0], "status": parts[1]})
        return devices

    def shell(self, command: str, timeout: int = 30) -> EmulatorResult:
        """执行Shell命令"""
        start = time.time()
        code, stdout, stderr = self._run(["shell", command], timeout)
        return EmulatorResult(
            success=code == 0, output=stdout, error=stderr, duration=time.time() - start
        )

    def push(self, local: str, remote: str) -> EmulatorResult:
        """推送文件"""
        start = time.time()
        code, stdout, stderr = self._run(["push", local, remote], timeout=60)
        return EmulatorResult(
            success=code == 0, output=stdout, error=stderr, duration=time.time() - start
        )

    def pull(self, remote: str, local: str) -> EmulatorResult:
        """拉取文件"""
        start = time.time()
        code, stdout, stderr = self._run(["pull", remote, local], timeout=60)
        return EmulatorResult(
            success=code == 0, output=stdout, error=stderr, duration=time.time() - start
        )

    def install(self, apk_path: str) -> EmulatorResult:
        """安装APK"""
        start = time.time()
        code, stdout, stderr = self._run(["install", "-r", apk_path], timeout=120)
        return EmulatorResult(
            success=code == 0, output=stdout, error=stderr, duration=time.time() - start
        )

    def forward(self, local: str, remote: str) -> EmulatorResult:
        """端口转发"""
        code, stdout, stderr = self._run(["forward", local, remote])
        return EmulatorResult(success=code == 0, output=stdout, error=stderr)

    def reverse(self, remote: str, local: str) -> EmulatorResult:
        """反向端口转发"""
        code, stdout, stderr = self._run(["reverse", remote, local])
        return EmulatorResult(success=code == 0, output=stdout, error=stderr)


class HookTemplate:
    """Hook模板"""

    def __init__(self, name: str, pattern: str, code: str) -> None:
        self.name = name
        self.pattern = pattern
        self.code = code

    def to_frida_script(self, **kwargs: Any) -> str:
        """转换为Frida脚本"""
        return self.code.format(**kwargs)


# 预设Hook模板
HOOK_TEMPLATES = {
    "network": HookTemplate(
        name="network",
        pattern="*HttpURLConnection*",
        code="""
console.log("Hook: Network Monitoring");
Interceptor.attach({{address}}, {
    onEnter: function(args) {
        this.url = args[0].toString();
        console.log("URL: " + this.url);
    },
    onLeave: function(retval) {
        console.log("Response: " + retval);
    }
});
""",
    ),
    "crypto": HookTemplate(
        name="crypto",
        pattern="*Cipher*",
        code="""
console.log("Hook: Crypto Operations");
Interceptor.attach({{address}}, {
    onEnter: function(args) {
        console.log("Algorithm: " + args[0]);
    }
});
""",
    ),
    "file": HookTemplate(
        name="file",
        pattern="*File*",
        code="""
console.log("Hook: File Operations");
Interceptor.attach({{address}}, {
    onEnter: function(args) {
        console.log("File: " + args[0].toString());
    }
});
""",
    ),
    "permissions": HookTemplate(
        name="permissions",
        pattern="*checkPermission*",
        code="""
console.log("Hook: Permission Check");
Interceptor.attach({{address}}, {
    onLeave: function(retval) {
        console.log("Permission result: " + retval);
    }
});
""",
    ),
}


class AndroidEmulatorManager:
    """Android Emulator管理器

    提供完整的模拟器生命周期管理和动态分析能力。
    """

    def __init__(self, config: Optional[EmulatorConfig] = None) -> None:
        self.config = config or EmulatorConfig()
        self.adb: Optional[ADBController] = None
        self.status = EmulatorStatus.STOPPED

        logger.info(f"AndroidEmulatorManager initialized: {self.config.avd_name}")

    def create_avd(self) -> bool:
        """创建AVD"""
        try:
            cmd = [
                "avdmanager",
                "create",
                "avd",
                "-n",
                self.config.avd_name,
                "-k",
                f"system-images;android-{self.config.api_level};google_apis;{self.config.abi}",
                "--force",
            ]

            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode == 0:
                logger.info(f"AVD created: {self.config.avd_name}")
                return True

            logger.error(f"Failed to create AVD: {result.stderr}")
            return False

        except Exception as e:
            logger.error(f"Error creating AVD: {e}")
            return False

    def start(self, wait_for_boot: bool = True) -> bool:
        """启动模拟器"""
        self.status = EmulatorStatus.STARTING

        try:
            cmd = [
                "emulator",
                "-avd",
                self.config.avd_name,
                "-memory",
                str(self.config.memory_mb),
                "-heap",
                str(self.config.heap_mb),
                "-cores",
                str(self.config.cpu_cores),
                "-wipe-data",
                "-no-boot-anim",
                "-no-audio",
                "-port",
                "5554",
            ]

            if not self.config.internet_enabled:
                cmd.extend(["-dns-server", "8.8.8.8"])

            # 启动模拟器
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            self.status = EmulatorStatus.BOOTING
            logger.info(f"Emulator starting: {self.config.avd_name}")

            # 等待启动
            if wait_for_boot:
                return self._wait_for_device_ready()

            return True

        except Exception as e:
            logger.error(f"Failed to start emulator: {e}")
            self.status = EmulatorStatus.ERROR
            return False

    def _wait_for_device_ready(self) -> bool:
        """等待设备就绪"""
        logger.info("Waiting for emulator to boot...")

        for _ in range(self.config.boot_timeout):
            time.sleep(1)

            # 检查设备是否在线
            self.adb = ADBController()
            devices = self.adb.devices()

            if devices:
                # 检查是否完全启动
                result = self.adb.shell("getprop sys.boot_completed")
                if result.success and "1" in result.output:
                    self.status = EmulatorStatus.READY
                    logger.info("Emulator ready")
                    return True

        logger.error("Emulator boot timeout")
        self.status = EmulatorStatus.ERROR
        return False

    def stop(self) -> bool:
        """停止模拟器"""
        try:
            if self.adb:
                self.adb.shell("kill -9 $(pidof emulator)", timeout=5)

            self.status = EmulatorStatus.STOPPED
            logger.info("Emulator stopped")
            return True

        except Exception as e:
            logger.error(f"Failed to stop emulator: {e}")
            return False

    def install_apk(self, apk_path: str) -> EmulatorResult:
        """安装APK"""
        if not self.adb:
            return EmulatorResult(success=False, error="Emulator not running")

        return self.adb.install(apk_path)

    def execute_hook(self, hook_name: str, address: str) -> EmulatorResult:
        """执行Hook

        Args:
            hook_name: Hook模板名称
            address: Hook地址

        Returns:
            执行结果
        """
        if hook_name not in HOOK_TEMPLATES:
            return EmulatorResult(success=False, error=f"Unknown hook: {hook_name}")

        template = HOOK_TEMPLATES[hook_name]
        script = template.to_frida_script(address=address)

        # 通过Frida执行
        if self.adb:
            return self.adb.shell(f"frida -U -f com.target.app -l {script}")

        return EmulatorResult(success=False, error="ADB not connected")

    def analyze_apk(self, apk_path: str, hooks: Optional[List[str]] = None) -> Dict[str, Any]:
        """分析APK

        Args:
            apk_path: APK路径
            hooks: 启用的Hook列表

        Returns:
            分析结果
        """
        results = {"install": None, "hooks": [], "network": None, "crypto": None, "files": None}

        # 安装APK
        results["install"] = self.install_apk(apk_path)

        # 执行Hooks
        hooks = hooks or ["network", "crypto", "file", "permissions"]
        for hook_name in hooks:
            result = self.execute_hook(hook_name, "0x0")
            results["hooks"].append(
                {"name": hook_name, "success": result.success, "output": result.output}
            )

        # 收集系统信息
        if self.adb:
            results["network"] = self.adb.shell("netstat -an").output
            results["crypto"] = self.adb.shell("ls /data/data/*/files/").output

        return results

    def check_availability(self) -> Dict[str, bool]:
        """检查组件可用性"""
        return {
            "avd_exists": self._check_avd_exists(),
            "emulator_available": self._check_emulator_available(),
            "adb_available": self._check_adb_available(),
            "frida_enabled": self.config.frida_enabled,
        }

    def _check_avd_exists(self) -> bool:
        """检查AVD是否存在"""
        try:
            result = subprocess.run(["avdmanager", "list", "avd"], capture_output=True, text=True)
            return self.config.avd_name in result.stdout
        except Exception:
            return False

    def _check_emulator_available(self) -> bool:
        """检查模拟器是否可用"""
        try:
            result = subprocess.run(["which", "emulator"], capture_output=True)
            return result.returncode == 0
        except Exception:
            return False

    def _check_adb_available(self) -> bool:
        """检查ADB是否可用"""
        try:
            result = subprocess.run(["adb", "version"], capture_output=True)
            return result.returncode == 0
        except Exception:
            return False


# 便捷函数
def create_emulator_manager(
    avd_name: str = "sentinel_emulator", api_level: int = 34, **kwargs: Any
) -> AndroidEmulatorManager:
    """创建模拟器管理器"""
    config = EmulatorConfig(avd_name=avd_name, api_level=api_level, **kwargs)
    return AndroidEmulatorManager(config)
