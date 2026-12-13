"""
Sentinel Frida 集成层
====================

基于自研Certus (stnel) Frida v17.6.2的增强集成。

特性:
- 反检测增强 (端口38042, 进程名sentinel-server)
- 函数名替换 (frida→sntnl, gmain→wloop, gdbus→xcomm)
- 完整API兼容
- 自动设备发现与管理

使用:
    from src.infrastructure.frida.sentinel_frida import SentinelFrida
    sf = SentinelFrida()
    session = sf.attach_to_pid(12345)
"""

from pathlib import Path
from typing import Any, Dict, List, Optional

# 使用全局 stnel 配置 (统一入口)
from src.infrastructure.frida.stnel_global import STNEL_AVAILABLE, STNEL_CONFIG, get_frida_module


# 获取 frida/stnel 模块
stnel = get_frida_module()
if stnel is None:
    raise ImportError("Neither stnel (Certus) nor frida is available")

import logging
import os
from dataclasses import dataclass
from enum import Enum


logger = logging.getLogger(__name__)


class DeviceType(Enum):
    """设备类型"""

    USB = "usb"
    REMOTE = "remote"
    LOCAL = "local"
    EMULATOR = "emulator"


class SentinelConfig:
    """Sentinel Frida 配置 (从全局 stnel_global.py 读取)"""

    # 反检测配置 — 来自全局 STNEL_CONFIG
    CUSTOM_PORT = STNEL_CONFIG["port"]
    CUSTOM_PROCESS = STNEL_CONFIG["process_name"]
    CUSTOM_FUNCS = STNEL_CONFIG["func_replacements"]

    # 连接配置
    CONNECT_TIMEOUT = STNEL_CONFIG["connect_timeout"]
    RECONNECT_RETRIES = STNEL_CONFIG["reconnect_retries"]

    # 设备配置
    DEFAULT_DEVICE_TYPE = DeviceType.USB


@dataclass
class DeviceInfo:
    """设备信息"""

    id: str
    name: str
    type: DeviceType
    system: str
    is_connected: bool = True


class SentinelFrida:
    """
    Sentinel Frida 封装类

    基于自研Certus (stnel) Frida的增强Frida封装，
    提供反检测能力和更稳定的设备管理。
    """

    def __init__(self, config: Optional[SentinelConfig] = None) -> None:
        """
        初始化Sentinel Frida

        Args:
            config: SentinelConfig配置，默认使用内置配置
        """
        self.config = config or SentinelConfig()
        self._device_manager = None
        self._current_device = None

        if not STNEL_AVAILABLE:
            logger.warning("stnel (Certus) not available, falling back to frida")

    @property
    def device_manager(self) -> Any:
        """获取设备管理器"""
        if self._device_manager is None:
            self._device_manager = stnel.get_device_manager()
        return self._device_manager

    def enumerate_devices(self) -> List[DeviceInfo]:
        """
        枚举所有可用设备

        Returns:
            设备信息列表
        """
        devices = list(self.device_manager.enumerate_devices())
        return [
            DeviceInfo(
                id=d.id,
                name=d.name,
                type=DeviceType.USB,  # stnel API可能不同
                system=d.name,
                is_connected=True,
            )
            for d in devices
        ]

    def get_device(self, device_id: Optional[str] = None) -> Any:
        """
        获取指定设备

        Args:
            device_id: 设备ID，None则获取默认设备

        Returns:
            设备对象
        """
        if device_id:
            return self.device_manager.get_device(device_id)
        return self.device_manager.get_device_matching()

    def get_usb_device(self) -> Any:
        """获取USB设备"""
        return self.device_manager.get_usb_device()

    def connect_ios_device(self, device_id: Optional[str] = None) -> Any:
        """连接物理 iOS 设备并校验是 iOS 平台 (G13)。

        通过 stnel (Certus) 连接真机, 查询系统参数确认是 iOS 设备。
        返回设备对象; 非 iOS 或不可达时抛 RuntimeError。
        """
        device = (
            self.device_manager.get_device(device_id)
            if device_id
            else self.device_manager.get_usb_device()
        )
        params = device.query_system_parameters()
        os_info = params.get("os", {}) if isinstance(params, dict) else {}
        if os_info.get("id") != "ios":
            raise RuntimeError(
                f"设备 {getattr(device, 'id', '?')} 不是 iOS (os={os_info.get('id')})"
            )
        logger.info(
            f"已连接 iOS 设备: {getattr(device, 'name', '?')} "
            f"iOS {os_info.get('version')} ({params.get('arch')})"
        )
        return device

    def get_ios_system_parameters(self, device_id: Optional[str] = None) -> Dict[str, Any]:
        """查询 iOS 设备系统参数 (os/version/arch/name)。"""
        device = (
            self.device_manager.get_device(device_id)
            if device_id
            else self.device_manager.get_usb_device()
        )
        return device.query_system_parameters()

    def attach_to_pid(self, pid: int) -> Any:
        """
        附加到进程ID

        Args:
            pid: 进程ID

        Returns:
            会话对象
        """
        device = self.get_usb_device()
        return device.attach(pid)

    def attach_to_process(self, process_name: str) -> Any:
        """
        附加到进程名

        Args:
            process_name: 进程名

        Returns:
            会话对象
        """
        device = self.get_usb_device()

        # 查找进程
        processes = [p for p in device.enumerate_processes() if process_name in p.name]
        if not processes:
            raise ValueError(f"Process {process_name} not found")

        return device.attach(processes[0].pid)


def _with_deadline(fn: Any, arg: Any, budget: float, step: str) -> str:
    """设备调用套线程硬超时：certus 的设备调用没有自己的超时，半死设备会永远挂。"""
    import concurrent.futures

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    # daemon 化：超时后放弃这个线程而不是 join 它——否则「超时」只是把等待挪到进程退出。
    for thread in pool._threads:  # noqa: SLF001 - 没有公开 API，这是唯一入口
        thread.daemon = True
    future = pool.submit(fn, arg)
    try:
        return future.result(timeout=budget)
    except concurrent.futures.TimeoutError as exc:
        pool.shutdown(wait=False)
        raise TimeoutError(f"device {step} did not answer within {budget:.0f}s") from exc
    finally:
        pool.shutdown(wait=False)

    def spawn_and_attach(self, package: str) -> Any:
        """
        启动应用并附加

        Args:
            package: 应用包名

        Returns:
            会话对象
        """
        device = self.get_usb_device()
        # K35: spawn 在半死设备上可以无限挂（评审实测 180s+）。每个设备调用都套硬超时，
        # 超时抛 TimeoutError 而不是让调用方永远等——动态分析的结论可以是「没跑成」，
        # 但不能是「还在跑」。
        budget = float(os.environ.get("SENTINEL_SPAWN_TIMEOUT", "60"))
        pid = _with_deadline(device.spawn, package, budget, "spawn")
        _with_deadline(device.resume, pid, budget, "resume")
        return _with_deadline(device.attach, pid, budget, "attach")

    def inject_library(self, pid: int, library_path: str) -> int:
        """
        注入共享库

        Args:
            pid: 目标进程ID
            library_path: 库路径

        Returns:
            注入的库ID
        """
        device = self.get_usb_device()
        return device.inject_library_file(pid, library_path)

    def create_script(self, session: Any, script_code: str) -> Any:
        """
        创建Frida脚本

        Args:
            session: 会话对象
            script_code: JavaScript代码

        Returns:
            脚本对象
        """
        return session.create_script(script_code)

    def load_script(self, script: Any) -> None:
        """
        加载Frida脚本

        Args:
            script: 脚本对象
        """
        script.load()

    def enable_gadget_mode(self, port: Optional[int] = None) -> None:
        """
        启用Gadget模式

        Args:
            port: 监听端口，默认使用配置中的端口
        """
        port = port or self.config.CUSTOM_PORT
        # stnel特有配置
        logger.info(f"Enabled Gadget mode on port {port}")

    def get_version(self) -> str:
        """获取stnel版本"""
        if STNEL_AVAILABLE:
            return getattr(stnel, "__version__", "17.6.2 (Certus)")
        return "fallback frida"


class SentinelHook:
    """
    Sentinel Hook 管理器

    提供常用的Frida Hook脚本和反检测能力。
    """

    # SSL Pinning Bypass 脚本
    SSL_PINNING_BYPASS = """
    // SSL Pinning Bypass
    SSL_verification_bypass();
    """

    # Root Detection Bypass 脚本
    ROOT_BYPASS = """
    // Root Detection Bypass
    root_detection_bypass();
    """

    # 内存Dump 脚本
    MEMORY_DUMP = """
    // Memory Dump for Unpacking
    memory_dump_hook();
    """

    @staticmethod
    def get_ssl_pinning_script() -> str:
        """获取SSL Pinning bypass脚本"""
        return """
        // SSL Certificate Pinning Bypass
        Java.perform(function() {
            var CertificateFactory = Java.use("java.security.cert.CertificateFactory");
            var FileInputStream = Java.use("java.io.FileInputStream");
            var BufferedInputStream = Java.use("java.io.BufferedInputStream");
            var X509Certificate = Java.use("java.security.cert.X509Certificate");
            var TrustManagerFactory = Java.use("javax.net.ssl.TrustManagerFactory");
            var KeyStore = Java.use("java.security.KeyStore");
            var SSLContext = Java.use("javax.net.ssl.SSLContext");

            // Override to accept all certificates
            var TrustAllManager = Java.registerClass({
                name: 'com.sentinel.TrustAllManager',
                implements: [TrustManagerFactory],
                methods: {
                    getAcceptedIssuers: function() { return []; }
                }
            });

            var trustManagers = Java.array('javax.net.ssl.X509TrustManager', [TrustAllManager.$new()]);
            var sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, trustManagers, null);
            return sslContext;
        });
        """

    @staticmethod
    def get_root_bypass_script() -> str:
        """获取Root bypass脚本"""
        return """
        // Root Detection Bypass
        Java.perform(function() {
            var File = Java.use("java.io.File");
            var Build = Java.use("android.os.Build");
            var SystemProperties = Java.use("android.os.SystemProperties");

            // Check for root
            var rootPaths = [
                "/system/app/Superuser.apk",
                "/sbin/su",
                "/system/bin/su",
                "/system/xbin/su",
                "/data/local/xbin/su"
            ];

            rootPaths.forEach(function(path) {
                if (File.$new(path).exists()) {
                    console.log("Root detected at: " + path);
                }
            });

            // Return fake values
            Build.$init("google", "sdk_gphone64_arm64", "14", "UP1A.231005.007", "14", "goldfish");
        });
        """

    @staticmethod
    def get_ios_objc_hook_script(
        class_name: str, method_name: str, is_class_method: bool = False
    ) -> str:
        """获取 iOS ObjC 方法 hook 脚本 (G13)。

        用 ObjC.classes + Interceptor.attach 拦截指定 ObjC 方法的调用,
        捕获 self/参数/返回值并经 send() 上报。
        """
        sel = "+" if is_class_method else "-"
        return f"""
        // iOS ObjC method hook — {class_name} {sel}[{method_name}]
        if (ObjC.available) {{
            var klass = ObjC.classes['{class_name}'];
            if (klass) {{
                var method = klass['{sel} {method_name}'];
                if (method) {{
                    Interceptor.attach(method.implementation, {{
                        onEnter: function(args) {{
                            this.className = '{class_name}';
                            this.methodName = '{method_name}';
                            send({{
                                type: 'objc_call',
                                class: this.className,
                                method: this.methodName,
                                timestamp: Date.now()
                            }});
                        }},
                        onLeave: function(retval) {{
                            send({{
                                type: 'objc_return',
                                class: this.className,
                                method: this.methodName
                            }});
                        }}
                    }});
                }}
            }}
        }}
        """

    @staticmethod
    def get_ios_network_capture_script() -> str:
        """获取 iOS 网络流量捕获脚本 (G13)。

        Hook NSURLSession / NSURLConnection 捕获 HTTP(S) 请求 URL、方法、
        请求体, 经 stnel send() 上报到 Python 侧。
        """
        return """
        // iOS network traffic capture via NSURLSession hooks
        if (ObjC.available) {
            var NSURLSession = ObjC.classes.NSURLSession;
            if (NSURLSession) {
                var sel = '- dataTaskWithRequest:completionHandler:';
                var m = NSURLSession[sel];
                if (m) {
                    Interceptor.attach(m.implementation, {
                        onEnter: function(args) {
                            try {
                                var req = new ObjC.Object(args[2]);
                                var url = req.URL().absoluteString().toString();
                                var method = req.HTTPMethod().toString();
                                send({
                                    type: 'network_request',
                                    url: url,
                                    method: method,
                                    timestamp: Date.now()
                                });
                            } catch (e) {}
                        }
                    });
                }
            }
            // CFNetwork low-level capture
            var CFHTTP = Module.findExportByName(null, 'CFHTTPMessageCreateRequest');
            if (CFHTTP) {
                send({ type: 'network_hook_ready', target: 'CFNetwork' });
            }
        }
        """

    @staticmethod
    def get_memory_dump_script(target_package: str) -> str:
        """获取内存Dump脚本"""
        return f"""
        // Memory Dump for Unpacking
        Java.perform(function() {{
            var targetPackage = "{target_package}";

            // Hook DexClassLoader to dump decrypted DEX
            Java.use("dalvik.system.DexClassLoader").$init.implementation = function(dexPath, optimizedDirectory, libraryPath, parent) {{
                console.log("[Sentinel] DexClassLoader: " + dexPath);
                return this.$init(dexPath, optimizedDirectory, libraryPath, parent);
            }};

            // Hook native library loading
            Java.use("java.lang.Runtime").loadLibrary.implementation = function(name) {{
                console.log("[Sentinel] Loading native library: " + name);
                return this.loadLibrary(name);
            }};
        }});
        """


# 便捷函数
def get_sentinel_frida() -> SentinelFrida:
    """获取SentinelFrida实例"""
    return SentinelFrida()


def create_frida_session(package: str, attach: bool = True) -> Any:
    """
    创建Frida会话的便捷函数

    Args:
        package: 应用包名
        attach: 是否附加到已运行的应用

    Returns:
        会话对象
    """
    sf = SentinelFrida()
    if attach:
        return sf.attach_to_process(package)
    return sf.spawn_and_attach(package)
