"""
Frida原生管理器
==============

提供Frida设备连接、会话管理和脚本注入的完整原生Python实现。

主要功能:
- 多设备连接管理 (USB/网络/模拟器)
- 应用生命周期监控
- 会话并发管理和资源优化
- 实时监控会话创建和管理
- 异常处理和自动恢复

优先使用自研Certus (stnel) Frida v17.6.2，回退到原生frida。
"""

import asyncio
import logging
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

# frida/stnel 通过全局统一入口获取 (Certus优先，降级frida)
from src.infrastructure.frida.stnel_global import STNEL_AVAILABLE, STNEL_CONFIG, get_frida_module


logger = logging.getLogger(__name__)

_frida_module = get_frida_module()
_using_stnel = STNEL_AVAILABLE


class DeviceType(Enum):
    """设备类型"""

    USB = "usb"
    REMOTE = "remote"
    LOCAL = "local"
    EMULATOR = "emulator"


class SessionState(Enum):
    """会话状态"""

    INITIALIZING = "initializing"
    ACTIVE = "active"
    PAUSED = "paused"
    FAILED = "failed"
    TERMINATED = "terminated"


@dataclass
class FridaDevice:
    """Frida设备信息"""

    device_id: str
    device_type: DeviceType
    name: str
    system: str
    access: str = ""
    is_connected: bool = False
    connection_time: Optional[datetime] = None
    last_error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FridaSession:
    """Frida会话信息"""

    session_id: str
    device_id: str
    process_name: str
    process_id: Optional[int] = None
    state: SessionState = SessionState.INITIALIZING
    created_at: datetime = field(default_factory=datetime.now)
    scripts: Dict[str, Any] = field(default_factory=dict)
    data_collectors: List[str] = field(default_factory=list)
    error_count: int = 0
    last_activity: datetime = field(default_factory=datetime.now)


class FridaNativeManager:
    """Frida原生管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化Frida原生管理器

        Args:
            config: 管理器配置
        """
        self.config = config or {}

        # 设备和会话管理
        self.connected_devices: Dict[str, FridaDevice] = {}
        self.active_sessions: Dict[str, FridaSession] = {}
        self.session_counter = 0

        # 脚本和监控管理
        self.loaded_scripts: Dict[str, Any] = {}
        self.active_monitors: Dict[str, Any] = {}

        # 状态管理
        self.is_initialized = False
        self.performance_stats = {
            "total_sessions": 0,
            "successful_connections": 0,
            "failed_connections": 0,
            "scripts_loaded": 0,
            "data_events_processed": 0,
        }

        # 回调函数
        self.message_handlers: Dict[str, Callable] = {}
        self.error_handlers: Dict[str, Callable] = {}

        logger.info("Frida原生管理器初始化完成")

    async def initialize(self) -> bool:
        """
        初始化管理器

        Returns:
            初始化是否成功
        """
        try:
            if self.is_initialized:
                return True

            # 初始化Frida环境
            await self._initialize_frida_environment()

            # 发现可用设备
            await self._discover_devices()

            self.is_initialized = True
            logger.info("Frida原生管理器初始化成功")
            return True

        except Exception as e:
            logger.error(f"Frida原生管理器初始化失败: {e}")
            return False

    async def _initialize_frida_environment(self) -> None:
        """初始化Frida环境"""
        try:
            # 检查Frida服务器版本
            if hasattr(frida, "get_local_device"):
                local_device = frida.get_local_device()
                logger.info(f"Frida本地设备: {local_device.name}")

        except Exception as e:
            raise RuntimeError(f"Frida环境初始化失败: {e}")

    async def _discover_devices(self) -> None:
        """发现可用设备"""
        try:
            # 获取本地设备
            try:
                local_device = frida.get_local_device()
                device_info = FridaDevice(
                    device_id="local",
                    device_type=DeviceType.LOCAL,
                    name=local_device.name,
                    system=local_device.system_name,
                    is_connected=True,
                    connection_time=datetime.now(),
                )
                self.connected_devices["local"] = device_info
                logger.info(f"发现本地设备: {device_info.name}")
            except Exception as e:
                logger.warning(f"无法连接本地设备: {e}")

            # 获取USB设备
            try:
                usb_device = frida.get_usb_device(timeout=5)
                device_info = FridaDevice(
                    device_id="usb",
                    device_type=DeviceType.USB,
                    name=usb_device.name,
                    system=usb_device.system_name,
                    is_connected=True,
                    connection_time=datetime.now(),
                )
                self.connected_devices["usb"] = device_info
                logger.info(f"发现USB设备: {device_info.name}")
            except Exception as e:
                logger.debug(f"未发现USB设备: {e}")

            # 获取远程设备
            try:
                remote_devices = frida.enumerate_devices()
                for device in remote_devices:
                    if device.type not in ["local", "usb"]:
                        device_info = FridaDevice(
                            device_id=device.id,
                            device_type=DeviceType.REMOTE,
                            name=device.name,
                            system=getattr(device, "system_name", "unknown"),
                            is_connected=True,
                            connection_time=datetime.now(),
                        )
                        self.connected_devices[device.id] = device_info
                        logger.info(f"发现远程设备: {device_info.name}")
            except Exception as e:
                logger.debug(f"枚举远程设备失败: {e}")

        except Exception as e:
            logger.error(f"设备发现失败: {e}")

    async def create_session(
        self, process_name: str, device_id: Optional[str] = None, spawn: bool = False
    ) -> str:
        """
        创建Frida会话

        Args:
            process_name: 目标进程名或包名
            device_id: 设备ID，None表示自动选择
            spawn: 是否启动新进程

        Returns:
            会话ID
        """
        if not self.is_initialized:
            await self.initialize()

        # 选择设备
        if device_id is None:
            device_id = self._select_best_device()

        if device_id not in self.connected_devices:
            raise ValueError(f"设备不存在: {device_id}")

        # 生成会话ID
        self.session_counter += 1
        session_id = f"frida_session_{self.session_counter}_{int(time.time())}"

        try:
            # 创建会话对象
            session = FridaSession(
                session_id=session_id,
                device_id=device_id,
                process_name=process_name,
                state=SessionState.INITIALIZING,
            )

            # 获取设备
            device = self._get_frida_device(device_id)

            if spawn:
                # 启动新进程
                process_id = device.spawn([process_name])
                session.process_id = process_id
                frida_session = device.attach(process_id)
            else:
                # 附加到现有进程
                frida_session = device.attach(process_name)
                session.process_id = frida_session.pid

            # 保存原生会话引用
            session.metadata = {"frida_session": frida_session}

            # 注册会话
            session.state = SessionState.ACTIVE
            self.active_sessions[session_id] = session

            # 更新统计
            self.performance_stats["total_sessions"] += 1
            self.performance_stats["successful_connections"] += 1

            logger.info(f"Frida会话创建成功: {session_id} -> {process_name}")
            return session_id

        except Exception as e:
            logger.error(f"创建Frida会话失败: {e}")
            self.performance_stats["failed_connections"] += 1
            raise RuntimeError(f"创建Frida会话失败: {e}")

    def _select_best_device(self) -> str:
        """选择最佳设备"""
        # 优先选择USB设备（通常是Android）
        for device_id, device in self.connected_devices.items():
            if device.device_type == DeviceType.USB and device.is_connected:
                return device_id

        # 其次选择本地设备
        for device_id, device in self.connected_devices.items():
            if device.device_type == DeviceType.LOCAL and device.is_connected:
                return device_id

        # 最后选择任何可用设备
        for device_id, device in self.connected_devices.items():
            if device.is_connected:
                return device_id

        raise RuntimeError("没有可用设备")

    def _get_frida_device(self, device_id: str) -> Any:
        """获取Frida设备对象"""
        device_info = self.connected_devices[device_id]

        if device_info.device_type == DeviceType.LOCAL:
            return frida.get_local_device()
        if device_info.device_type == DeviceType.USB:
            return frida.get_usb_device()
        return frida.get_device(device_id)

    async def load_script(
        self, session_id: str, script_code: str, script_name: Optional[str] = None
    ) -> str:
        """
        加载Frida脚本

        Args:
            session_id: 会话ID
            script_code: JavaScript脚本代码
            script_name: 脚本名称

        Returns:
            脚本ID
        """
        session = self.active_sessions.get(session_id)
        if not session:
            raise ValueError(f"会话不存在: {session_id}")

        if session.state != SessionState.ACTIVE:
            raise RuntimeError(f"会话状态异常: {session.state}")

        # 生成脚本ID
        script_id = f"script_{len(session.scripts)}_{uuid.uuid4().hex[:8]}"
        if script_name:
            script_id = f"{script_name}_{script_id}"

        try:
            frida_session = session.metadata.get("frida_session")
            if not frida_session:
                raise RuntimeError(f"会话 {session_id} 没有有效的Frida会话对象")

            # 创建并加载脚本
            script = frida_session.create_script(script_code)

            # 设置消息处理
            script.on(
                "message",
                lambda message, data: self._handle_script_message(
                    session_id, script_id, message, data
                ),
            )

            script.load()

            # 保存脚本引用
            session.scripts[script_id] = {
                "script": script,
                "code": script_code,
                "name": script_name,
                "loaded_at": datetime.now(),
            }

            # 更新统计
            self.performance_stats["scripts_loaded"] += 1

            logger.info(f"脚本加载成功: {script_id}")
            return script_id

        except Exception as e:
            logger.error(f"脚本加载失败: {e}")
            session.error_count += 1
            raise RuntimeError(f"脚本加载失败: {e}")

    def _handle_script_message(
        self, session_id: str, script_id: str, message: Dict[str, Any], data: Optional[bytes]
    ) -> None:
        """处理脚本消息"""
        try:
            # 更新会话活动时间
            if session_id in self.active_sessions:
                self.active_sessions[session_id].last_activity = datetime.now()

            # 处理消息
            message_type = message.get("type", "unknown")

            if message_type == "log":
                logger.debug(f"脚本日志 [{script_id}]: {message.get('payload', '')}")
            elif message_type == "error":
                logger.error(f"脚本错误 [{script_id}]: {message.get('description', '')}")
                if session_id in self.active_sessions:
                    self.active_sessions[session_id].error_count += 1
            elif message_type == "send":
                # 处理数据消息
                payload = message.get("payload", {})
                self._route_data_message(session_id, script_id, payload, data)

            # 调用自定义处理器
            if session_id in self.message_handlers:
                self.message_handlers[session_id](message, data)

            # 更新统计
            self.performance_stats["data_events_processed"] += 1

        except Exception as e:
            logger.error(f"处理脚本消息失败: {e}")

    def _route_data_message(
        self, session_id: str, script_id: str, payload: Dict[str, Any], data: Optional[bytes]
    ) -> None:
        """路由数据消息到相应的收集器"""
        try:
            data_type = payload.get("type", "unknown")

            # 根据数据类型路由到不同的处理器
            if data_type == "api_call":
                self._handle_api_call_data(session_id, payload)
            elif data_type == "network_request":
                self._handle_network_data(session_id, payload)
            elif data_type == "crypto_operation":
                self._handle_crypto_data(session_id, payload)
            elif data_type == "file_operation":
                self._handle_file_data(session_id, payload)
            elif data_type == "memory_operation":
                self._handle_memory_data(session_id, payload, data)
            else:
                logger.debug(f"未知数据类型: {data_type}")

        except Exception as e:
            logger.error(f"路由数据消息失败: {e}")

    def _handle_api_call_data(self, session_id: str, payload: Dict[str, Any]) -> None:
        """处理API调用数据"""
        # 这里将与数据收集器集成
        logger.debug(f"API调用数据: {payload.get('method_name', 'unknown')}")

    def _handle_network_data(self, session_id: str, payload: Dict[str, Any]) -> None:
        """处理网络数据"""
        logger.debug(f"网络请求数据: {payload.get('url', 'unknown')}")

    def _handle_crypto_data(self, session_id: str, payload: Dict[str, Any]) -> None:
        """处理加密数据"""
        logger.debug(f"加密操作数据: {payload.get('operation', 'unknown')}")

    def _handle_file_data(self, session_id: str, payload: Dict[str, Any]) -> None:
        """处理文件操作数据"""
        logger.debug(f"文件操作数据: {payload.get('path', 'unknown')}")

    def _handle_memory_data(
        self, session_id: str, payload: Dict[str, Any], data: Optional[bytes]
    ) -> None:
        """处理内存操作数据"""
        logger.debug(f"内存操作数据: {payload.get('address', 'unknown')}")

    async def close_session(self, session_id: str) -> bool:
        """
        关闭Frida会话

        Args:
            session_id: 会话ID

        Returns:
            关闭是否成功
        """
        session = self.active_sessions.get(session_id)
        if not session:
            logger.warning(f"会话不存在: {session_id}")
            return False

        try:
            # 卸载所有脚本
            for script_id, script_info in session.scripts.items():
                if script_info["script"]:
                    try:
                        script_info["script"].unload()
                    except Exception as e:
                        logger.warning(f"卸载脚本失败 {script_id}: {e}")

            # 分离会话
            if session.metadata.get("frida_session"):
                try:
                    session.metadata["frida_session"].detach()
                except Exception as e:
                    logger.warning(f"分离会话失败: {e}")

            # 更新状态
            session.state = SessionState.TERMINATED

            # 移除会话
            del self.active_sessions[session_id]

            logger.info(f"Frida会话关闭成功: {session_id}")
            return True

        except Exception as e:
            logger.error(f"关闭Frida会话失败: {e}")
            return False

    def get_session_status(self, session_id: str) -> Optional[Dict[str, Any]]:
        """获取会话状态"""
        session = self.active_sessions.get(session_id)
        if not session:
            return None

        return {
            "session_id": session.session_id,
            "device_id": session.device_id,
            "process_name": session.process_name,
            "process_id": session.process_id,
            "state": session.state.value,
            "created_at": session.created_at.isoformat(),
            "last_activity": session.last_activity.isoformat(),
            "scripts_count": len(session.scripts),
            "error_count": session.error_count,
        }

    def get_device_list(self) -> List[Dict[str, Any]]:
        """获取设备列表"""
        return [
            {
                "device_id": device.device_id,
                "device_type": device.device_type.value,
                "name": device.name,
                "system": device.system,
                "is_connected": device.is_connected,
                "connection_time": (
                    device.connection_time.isoformat() if device.connection_time else None
                ),
                "last_error": device.last_error,
            }
            for device in self.connected_devices.values()
        ]

    def get_manager_stats(self) -> Dict[str, Any]:
        """获取管理器统计信息"""
        return {
            "is_initialized": self.is_initialized,
            "frida_available": True,
            "connected_devices": len(self.connected_devices),
            "active_sessions": len(self.active_sessions),
            "performance_stats": self.performance_stats.copy(),
        }

    async def shutdown(self) -> None:
        """关闭管理器"""
        logger.info("关闭Frida原生管理器...")

        # 关闭所有会话
        session_ids = list(self.active_sessions.keys())
        for session_id in session_ids:
            await self.close_session(session_id)

        # 清理资源
        self.connected_devices.clear()
        self.loaded_scripts.clear()
        self.active_monitors.clear()

        # 重置状态
        self.is_initialized = False

        logger.info("Frida原生管理器已关闭")
