"""Enhanced iOS device connector with advanced features."""

import asyncio
import hashlib
import json
import logging
import queue
import subprocess
import sys
import threading
import time
import weakref
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..utils.error_handler import DeviceConnectionError, ErrorCategory, ErrorSeverity, handle_errors
from ..utils.integration import with_error_handling, with_operation_logging
from ..utils.logger import LogCategory, get_logger


logger = get_logger("ios_device_connector", LogCategory.DEVICE)


class DeviceState(Enum):
    """设备状态枚举"""

    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    AUTHENTICATING = "authenticating"
    AUTHENTICATED = "authenticated"
    ERROR = "error"
    BUSY = "busy"
    IDLE = "idle"


class ConnectionType(Enum):
    """连接类型枚举"""

    USB = "usb"
    WIFI = "wifi"
    NETWORK = "network"
    BLUETOOTH = "bluetooth"


@dataclass
class DeviceInfo:
    """设备信息数据类"""

    device_id: str
    name: str
    model: str
    ios_version: str
    connection_type: ConnectionType
    state: DeviceState = DeviceState.DISCONNECTED
    last_seen: datetime = field(default_factory=datetime.now)
    capabilities: Set[str] = field(default_factory=set)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ConnectionConfig:
    """连接配置"""

    max_retries: int = 3
    retry_delay: float = 1.0
    connection_timeout: float = 30.0
    heartbeat_interval: float = 5.0
    max_idle_time: float = 300.0
    auto_reconnect: bool = True
    connection_pool_size: int = 10
    max_devices_per_type: int = 5


class ConnectionPool:
    """连接池管理器"""

    def __init__(self, config: ConnectionConfig) -> None:
        self.config = config
        self.connections: Dict[str, Any] = {}
        self.available: queue.Queue = queue.Queue()
        self.in_use: Set[str] = set()
        self._lock = threading.Lock()
        self.logger = get_logger("connection_pool", LogCategory.DEVICE)

        # 初始化连接池
        for i in range(config.connection_pool_size):
            conn_id = f"conn_{i}"
            self.available.put(conn_id)
            self.connections[conn_id] = None

    def acquire(self, timeout: Optional[float] = None) -> Tuple[str, Any]:
        """获取连接"""
        try:
            conn_id = self.available.get(timeout=timeout)
            with self._lock:
                self.in_use.add(conn_id)
            self.logger.debug_with_context(f"Acquired connection: {conn_id}")
            return conn_id, self.connections.get(conn_id)
        except queue.Empty:
            raise DeviceConnectionError("No available connections in pool")

    def release(self, conn_id: str) -> None:
        """释放连接"""
        with self._lock:
            if conn_id in self.in_use:
                self.in_use.remove(conn_id)
                self.available.put(conn_id)
                self.logger.debug_with_context(f"Released connection: {conn_id}")

    def update_connection(self, conn_id: str, connection: Any) -> None:
        """更新连接对象"""
        with self._lock:
            self.connections[conn_id] = connection

    def get_stats(self) -> Dict[str, Any]:
        """获取连接池统计"""
        with self._lock:
            return {
                "total": self.config.connection_pool_size,
                "available": self.available.qsize(),
                "in_use": len(self.in_use),
                "connections": list(self.connections.keys()),
            }


class DeviceMonitor:
    """设备状态监控器"""

    def __init__(self, connector: "EnhancedDeviceConnector") -> None:
        self.connector = weakref.ref(connector)
        self.logger = get_logger("device_monitor", LogCategory.DEVICE)
        self.running = False
        self._monitor_thread = None
        self._callbacks: Dict[str, List[Callable]] = defaultdict(list)

    def start(self) -> None:
        """启动监控"""
        if not self.running:
            self.running = True
            self._monitor_thread = threading.Thread(target=self._monitor_loop)
            self._monitor_thread.daemon = True
            self._monitor_thread.start()
            self.logger.info_with_context("Device monitor started")

    def stop(self) -> None:
        """停止监控"""
        self.running = False
        if self._monitor_thread:
            self._monitor_thread.join(timeout=5)
        self.logger.info_with_context("Device monitor stopped")

    def add_callback(self, event: str, callback: Callable) -> None:
        """添加事件回调"""
        self._callbacks[event].append(callback)

    def _monitor_loop(self) -> None:
        """监控循环"""
        while self.running:
            try:
                connector = self.connector()
                if not connector:
                    break

                # 检查设备状态
                self._check_device_states(connector)

                # 检查连接健康
                self._check_connection_health(connector)

                # 检查资源使用
                self._check_resource_usage(connector)

                time.sleep(5)  # 监控间隔

            except Exception as e:
                self.logger.error_with_context(
                    "Monitor loop error", context={"error": str(e)}, exc_info=True
                )

    def _check_device_states(self, connector: "EnhancedDeviceConnector") -> None:
        """检查设备状态"""
        for device_id, device in connector.devices.items():
            # 检查连接超时
            if device.state == DeviceState.CONNECTED:
                idle_time = (datetime.now() - device.last_seen).total_seconds()
                if idle_time > connector.config.max_idle_time:
                    self._trigger_callback("device_idle", device_id, idle_time)

            # 检查错误状态
            elif device.state == DeviceState.ERROR:
                self._trigger_callback("device_error", device_id, device)

    def _check_connection_health(self, connector: "EnhancedDeviceConnector") -> None:
        """检查连接健康状态"""
        for device_id, device in connector.devices.items():
            if device.state in [DeviceState.CONNECTED, DeviceState.AUTHENTICATED]:
                # 发送心跳
                if not connector._send_heartbeat(device_id):
                    self._trigger_callback("heartbeat_failed", device_id)

    def _check_resource_usage(self, connector: "EnhancedDeviceConnector") -> None:
        """检查资源使用情况"""
        pool_stats = connector.connection_pool.get_stats()
        if pool_stats["available"] == 0:
            self._trigger_callback("pool_exhausted", pool_stats)

    def _trigger_callback(self, event: str, *args: Any, **kwargs: Any) -> None:
        """触发回调"""
        for callback in self._callbacks.get(event, []):
            try:
                callback(*args, **kwargs)
            except Exception as e:
                self.logger.error_with_context(
                    f"Callback error for event: {event}", context={"error": str(e)}, exc_info=True
                )


class EnhancedDeviceConnector:
    """增强的iOS设备连接器"""

    def __init__(self, config: Optional[ConnectionConfig] = None) -> None:
        self.config = config or ConnectionConfig()
        self.devices: Dict[str, DeviceInfo] = {}
        self.connection_pool = ConnectionPool(self.config)
        self.monitor = DeviceMonitor(self)
        self.logger = logger
        self._executor = ThreadPoolExecutor(max_workers=10)
        self._lock = threading.Lock()
        self._event_loop = None
        self._background_tasks: List[asyncio.Task] = []

        # 启动监控
        self.monitor.start()

        # 设置监控回调
        self._setup_monitor_callbacks()

    def _setup_monitor_callbacks(self) -> None:
        """设置监控回调"""
        self.monitor.add_callback("device_idle", self._handle_device_idle)
        self.monitor.add_callback("device_error", self._handle_device_error)
        self.monitor.add_callback("heartbeat_failed", self._handle_heartbeat_failed)
        self.monitor.add_callback("pool_exhausted", self._handle_pool_exhausted)

    @with_error_handling(category=ErrorCategory.DEVICE_CONNECTION)
    @with_operation_logging("connect_device", category=LogCategory.DEVICE)
    def connect_device(
        self, device_id: str, connection_type: ConnectionType = ConnectionType.USB, **kwargs: Any
    ) -> bool:
        """连接iOS设备"""
        if device_id in self.devices and self.devices[device_id].state == DeviceState.CONNECTED:
            self.logger.info_with_context(
                f"Device already connected: {device_id}",
                context={"state": self.devices[device_id].state.value},
            )
            return True

        # 创建设备信息
        device_info = self._create_device_info(device_id, connection_type, **kwargs)

        # 开始连接流程
        return self._connect_with_retry(device_info)

    def _create_device_info(
        self, device_id: str, connection_type: ConnectionType, **kwargs: Any
    ) -> DeviceInfo:
        """创建设备信息"""
        # 获取设备基本信息
        device_details = self._get_device_details(device_id)

        device_info = DeviceInfo(
            device_id=device_id,
            name=device_details.get("name", "Unknown Device"),
            model=device_details.get("model", "Unknown Model"),
            ios_version=device_details.get("ios_version", "Unknown"),
            connection_type=connection_type,
            state=DeviceState.DISCONNECTED,
            metadata=kwargs,
        )

        # 注册设备
        with self._lock:
            self.devices[device_id] = device_info

        return device_info

    def _get_device_details(self, device_id: str) -> Dict[str, str]:
        """获取设备详细信息"""
        try:
            # 使用libimobiledevice获取设备信息
            cmd = ["ideviceinfo", "-u", device_id, "--json"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)

            if result.returncode == 0:
                info = json.loads(result.stdout)
                return {
                    "name": info.get("DeviceName", "Unknown"),
                    "model": info.get("ProductType", "Unknown"),
                    "ios_version": info.get("ProductVersion", "Unknown"),
                }
        except Exception as e:
            self.logger.warning_with_context(
                f"Failed to get device details: {device_id}", context={"error": str(e)}
            )

        return {}

    def _connect_with_retry(self, device_info: DeviceInfo) -> bool:
        """带重试的连接流程"""
        device_id = device_info.device_id

        for attempt in range(self.config.max_retries):
            try:
                # 更新状态
                device_info.state = DeviceState.CONNECTING

                # 获取连接
                conn_id, _ = self.connection_pool.acquire(timeout=self.config.connection_timeout)

                # 建立连接
                if self._establish_connection(device_info, conn_id):
                    device_info.state = DeviceState.CONNECTED
                    device_info.last_seen = datetime.now()

                    # 进行身份验证
                    if self._authenticate_device(device_info):
                        device_info.state = DeviceState.AUTHENTICATED
                        self.logger.info_with_context(
                            f"Device connected and authenticated: {device_id}",
                            context={"attempts": attempt + 1},
                        )
                        return True

                # 连接失败，释放资源
                self.connection_pool.release(conn_id)

            except Exception as e:
                self.logger.error_with_context(
                    f"Connection attempt {attempt + 1} failed",
                    context={"device_id": device_id, "error": str(e)},
                )

            # 重试延迟
            if attempt < self.config.max_retries - 1:
                time.sleep(self.config.retry_delay * (2**attempt))

        # 所有重试失败
        device_info.state = DeviceState.ERROR
        raise DeviceConnectionError(
            f"Failed to connect to device after {self.config.max_retries} attempts",
            device_id=device_id,
        )

    def _establish_connection(self, device_info: DeviceInfo, conn_id: str) -> bool:
        """建立实际连接"""
        device_id = device_info.device_id

        if device_info.connection_type == ConnectionType.USB:
            # USB连接
            return self._establish_usb_connection(device_id, conn_id)
        if device_info.connection_type == ConnectionType.WIFI:
            # WiFi连接
            return self._establish_wifi_connection(device_id, conn_id)
        raise NotImplementedError(f"Connection type not supported: {device_info.connection_type}")

    def _establish_usb_connection(self, device_id: str, conn_id: str) -> bool:
        """建立USB连接"""
        try:
            # 启动usbmuxd代理
            # TODO(Phase2): 硬编码 27042 = iOS frida-server 默认端口.
            # iOS 暂无 stnel build (codesign 限制), 当前合理. 见 memory/certus_frida_integration.md
            port = 27015 + hash(device_id) % 1000
            cmd = ["iproxy", str(port), "27042", device_id]
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            # 保存连接信息
            connection = {"type": "usb", "port": port, "process": process, "device_id": device_id}

            self.connection_pool.update_connection(conn_id, connection)

            # 验证连接
            time.sleep(1)  # 等待代理启动
            return self._verify_connection(device_id, port)

        except Exception as e:
            self.logger.error_with_context(
                f"USB connection failed: {device_id}", context={"error": str(e)}, exc_info=True
            )
            return False

    def _establish_wifi_connection(self, device_id: str, conn_id: str) -> bool:
        """建立WiFi连接"""
        try:
            # 获取设备网络信息
            network_info = self._get_device_network_info(device_id)
            if not network_info:
                return False

            # 建立网络连接
            connection = {
                "type": "wifi",
                "address": network_info["address"],
                "port": network_info["port"],
                "device_id": device_id,
            }

            self.connection_pool.update_connection(conn_id, connection)

            # 验证连接
            return self._verify_network_connection(network_info["address"], network_info["port"])

        except Exception as e:
            self.logger.error_with_context(
                f"WiFi connection failed: {device_id}", context={"error": str(e)}, exc_info=True
            )
            return False

    def _authenticate_device(self, device_info: DeviceInfo) -> bool:
        """设备身份验证"""
        device_info.state = DeviceState.AUTHENTICATING

        try:
            # 检查信任状态
            if self._check_trust_status(device_info.device_id):
                # 获取设备功能
                capabilities = self._get_device_capabilities(device_info.device_id)
                device_info.capabilities.update(capabilities)
                return True
            # 请求信任
            return self._request_trust(device_info.device_id)

        except Exception as e:
            self.logger.error_with_context(
                f"Authentication failed: {device_info.device_id}",
                context={"error": str(e)},
                exc_info=True,
            )
            return False

    def _send_heartbeat(self, device_id: str) -> bool:
        """发送心跳包"""
        try:
            if device_id not in self.devices:
                return False

            device = self.devices[device_id]
            if device.state not in [DeviceState.CONNECTED, DeviceState.AUTHENTICATED]:
                return False

            # 发送心跳命令
            cmd = ["idevicediagnostics", "sleep", "0", "-u", device_id]
            result = subprocess.run(cmd, capture_output=True, timeout=5)

            if result.returncode == 0:
                device.last_seen = datetime.now()
                return True

            return False

        except Exception as e:
            self.logger.warning_with_context(
                f"Heartbeat failed: {device_id}", context={"error": str(e)}
            )
            return False

    # 监控回调处理方法
    def _handle_device_idle(self, device_id: str, idle_time: float) -> None:
        """处理设备空闲"""
        self.logger.warning_with_context(
            f"Device idle detected: {device_id}", context={"idle_time": idle_time}
        )

        if self.config.auto_reconnect:
            # 尝试重新激活连接
            self._send_heartbeat(device_id)

    def _handle_device_error(self, device_id: str, device: DeviceInfo) -> None:
        """处理设备错误"""
        self.logger.error_with_context(
            f"Device error detected: {device_id}", context={"state": device.state.value}
        )

        if self.config.auto_reconnect:
            # 尝试重新连接
            self._schedule_reconnect(device_id)

    def _handle_heartbeat_failed(self, device_id: str) -> None:
        """处理心跳失败"""
        self.logger.warning_with_context(f"Heartbeat failed: {device_id}")

        if device_id in self.devices:
            device = self.devices[device_id]
            if self.config.auto_reconnect and device.state != DeviceState.ERROR:
                # 尝试恢复连接
                self._schedule_reconnect(device_id)

    def _handle_pool_exhausted(self, pool_stats: Dict[str, Any]) -> None:
        """处理连接池耗尽"""
        self.logger.critical_with_context("Connection pool exhausted", context=pool_stats)

        # 可以实现动态扩展连接池的逻辑

    def _schedule_reconnect(self, device_id: str) -> None:
        """计划重新连接"""

        def reconnect() -> None:
            try:
                if device_id in self.devices:
                    device = self.devices[device_id]
                    self.connect_device(
                        device_id, connection_type=device.connection_type, **device.metadata
                    )
            except Exception as e:
                self.logger.error_with_context(
                    f"Reconnect failed: {device_id}", context={"error": str(e)}
                )

        # 在后台线程中执行重连
        self._executor.submit(reconnect)

    # 辅助方法
    def _verify_connection(self, device_id: str, port: int) -> bool:
        """验证USB连接"""
        try:
            # 尝试连接到代理端口
            import socket

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            result = sock.connect_ex(("localhost", port))
            sock.close()
            return result == 0
        except Exception:
            return False

    def _verify_network_connection(self, address: str, port: int) -> bool:
        """验证网络连接"""
        try:
            import socket

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            result = sock.connect_ex((address, port))
            sock.close()
            return result == 0
        except Exception:
            return False

    def _check_trust_status(self, device_id: str) -> bool:
        """检查设备信任状态"""
        try:
            cmd = ["idevicepair", "validate", "-u", device_id]
            result = subprocess.run(cmd, capture_output=True, text=True)
            return result.returncode == 0
        except Exception:
            return False

    def _request_trust(self, device_id: str) -> bool:
        """请求设备信任"""
        try:
            cmd = ["idevicepair", "pair", "-u", device_id]
            result = subprocess.run(cmd, capture_output=True, text=True)
            return result.returncode == 0
        except Exception:
            return False

    def _get_device_capabilities(self, device_id: str) -> Set[str]:
        """获取设备功能列表"""
        capabilities = set()

        try:
            # 检查基本功能
            cmd = ["ideviceinfo", "-k", "DeviceClass", "-u", device_id]
            result = subprocess.run(cmd, capture_output=True, text=True)

            if result.returncode == 0:
                device_class = result.stdout.strip()
                capabilities.add(f"class:{device_class}")

            # 检查开发者模式
            if self._check_developer_mode(device_id):
                capabilities.add("developer_mode")

            # 检查其他功能
            capabilities.update(self._check_additional_capabilities(device_id))

        except Exception as e:
            self.logger.warning_with_context(
                f"Failed to get capabilities: {device_id}", context={"error": str(e)}
            )

        return capabilities

    def _check_developer_mode(self, device_id: str) -> bool:
        """检查开发者模式"""
        try:
            cmd = ["ideviceinfo", "-k", "DeveloperModeStatus", "-u", device_id]
            result = subprocess.run(cmd, capture_output=True, text=True)
            return result.returncode == 0 and result.stdout.strip() == "1"
        except Exception:
            return False

    def _check_additional_capabilities(self, device_id: str) -> Set[str]:
        """检查其他功能"""
        capabilities = set()

        # 检查是否支持截屏
        if self._can_take_screenshot(device_id):
            capabilities.add("screenshot")

        # 检查是否支持系统日志
        if self._can_access_syslog(device_id):
            capabilities.add("syslog")

        # 检查是否支持崩溃日志
        if self._can_access_crash_logs(device_id):
            capabilities.add("crash_logs")

        return capabilities

    def _can_take_screenshot(self, device_id: str) -> bool:
        """检查截屏功能"""
        try:
            cmd = ["idevicescreenshot", "--help"]
            result = subprocess.run(cmd, capture_output=True)
            return result.returncode == 0
        except Exception:
            return False

    def _can_access_syslog(self, device_id: str) -> bool:
        """检查系统日志访问"""
        try:
            cmd = ["idevicesyslog", "--help"]
            result = subprocess.run(cmd, capture_output=True)
            return result.returncode == 0
        except Exception:
            return False

    def _can_access_crash_logs(self, device_id: str) -> bool:
        """检查崩溃日志访问"""
        try:
            cmd = ["idevicecrashreport", "--help"]
            result = subprocess.run(cmd, capture_output=True)
            return result.returncode == 0
        except Exception:
            return False

    def _get_device_network_info(self, device_id: str) -> Optional[Dict[str, Any]]:
        """获取设备网络信息"""
        try:
            # 这里应该实现通过mDNS或其他方式发现设备的网络地址
            # 简化实现，返回模拟数据
            return {"address": "192.168.1.100", "port": 62078}
        except Exception:
            return None

    # 公共接口方法
    @with_operation_logging("disconnect_device", category=LogCategory.DEVICE)
    def disconnect_device(self, device_id: str) -> bool:
        """断开设备连接"""
        if device_id not in self.devices:
            return False

        device = self.devices[device_id]

        try:
            # 清理连接
            for conn_id, connection in self.connection_pool.connections.items():
                if connection and connection.get("device_id") == device_id:
                    if connection.get("type") == "usb":
                        # 终止代理进程
                        process = connection.get("process")
                        if process:
                            process.terminate()
                            process.wait(timeout=5)

                    # 清理连接
                    self.connection_pool.update_connection(conn_id, None)
                    self.connection_pool.release(conn_id)

            # 更新设备状态
            device.state = DeviceState.DISCONNECTED

            self.logger.info_with_context(f"Device disconnected: {device_id}")
            return True

        except Exception as e:
            self.logger.error_with_context(
                f"Disconnect failed: {device_id}", context={"error": str(e)}, exc_info=True
            )
            return False

    def get_connected_devices(self) -> List[DeviceInfo]:
        """获取已连接的设备列表"""
        return [
            device
            for device in self.devices.values()
            if device.state in [DeviceState.CONNECTED, DeviceState.AUTHENTICATED]
        ]

    def get_device_info(self, device_id: str) -> Optional[DeviceInfo]:
        """获取设备信息"""
        return self.devices.get(device_id)

    def get_device_state(self, device_id: str) -> Optional[DeviceState]:
        """获取设备状态"""
        device = self.devices.get(device_id)
        return device.state if device else None

    def get_pool_stats(self) -> Dict[str, Any]:
        """获取连接池统计"""
        return self.connection_pool.get_stats()

    def execute_command(
        self, device_id: str, command: List[str], timeout: Optional[float] = None
    ) -> subprocess.CompletedProcess:
        """在设备上执行命令"""
        if device_id not in self.devices:
            raise DeviceConnectionError(f"Device not connected: {device_id}")

        device = self.devices[device_id]
        if device.state != DeviceState.AUTHENTICATED:
            raise DeviceConnectionError(
                f"Device not authenticated: {device_id} (state: {device.state.value})"
            )

        # 添加设备ID到命令
        cmd = command.copy()
        if "-u" not in cmd:
            cmd.extend(["-u", device_id])

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout or 30)

            # 更新最后活动时间
            device.last_seen = datetime.now()

            return result

        except subprocess.TimeoutExpired:
            raise DeviceConnectionError(f"Command timeout: {' '.join(cmd)}", device_id=device_id)
        except Exception as e:
            raise DeviceConnectionError(
                f"Command execution failed: {' '.join(cmd)}",
                device_id=device_id,
                context={"error": str(e)},
            )

    def cleanup(self) -> None:
        """清理资源"""
        # 停止监控
        self.monitor.stop()

        # 断开所有设备
        for device_id in list(self.devices.keys()):
            self.disconnect_device(device_id)

        # 关闭线程池
        self._executor.shutdown(wait=True)

        self.logger.info_with_context("Device connector cleaned up")


# 便捷函数
def create_device_connector(config: Optional[ConnectionConfig] = None) -> EnhancedDeviceConnector:
    """创建设备连接器实例"""
    return EnhancedDeviceConnector(config)


# 默认连接器实例
default_connector = create_device_connector()
