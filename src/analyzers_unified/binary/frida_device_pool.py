#!/usr/bin/env python3

"""
Frida设备池管理器 v0.3.9

管理多个Frida设备，支持并行分析。

作者: Claude
日期: 2026-02-17
版本: 0.3.9-beta
"""

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger("frida_device_pool")


class DeviceStatus(Enum):
    """设备状态"""

    AVAILABLE = "available"
    BUSY = "busy"
    OFFLINE = "offline"
    ERROR = "error"


@dataclass
class DeviceInfo:
    """设备信息"""

    device_id: str
    name: str
    device_type: str  # usb, remote, emulator
    status: DeviceStatus = DeviceStatus.AVAILABLE
    current_task: Optional[str] = None
    last_used: float = field(default_factory=time.time)
    error_count: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AnalysisTask:
    """分析任务"""

    task_id: str
    apk_path: str
    package_name: str
    script_names: List[str]
    priority: int = 5
    status: str = "pending"
    device_id: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None


class FridaDevicePool:
    """
    Frida设备池管理器

    管理多个Frida设备，支持：
    - 设备发现与注册
    - 任务调度与负载均衡
    - 设备健康检查
    - 故障转移
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化设备池

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self._devices: Dict[str, DeviceInfo] = {}
        self._tasks: Dict[str, AnalysisTask] = {}
        self._lock = threading.RLock()
        self._running = False

        # 配置
        self._max_concurrent_per_device = self.config.get("max_concurrent", 1)
        self._task_timeout = self.config.get("task_timeout", 300)  # 5分钟
        self._health_check_interval = self.config.get("health_check_interval", 60)

        logger.info("FridaDevicePool initialized")

    def register_device(
        self, device_id: str, name: str, device_type: str, metadata: Optional[Dict] = None
    ) -> bool:
        """
        注册设备

        Args:
            device_id: 设备ID
            name: 设备名称
            device_type: 设备类型
            metadata: 额外信息

        Returns:
            是否成功
        """
        with self._lock:
            if device_id in self._devices:
                logger.warning(f"Device {device_id} already registered")
                return False

            device = DeviceInfo(
                device_id=device_id,
                name=name,
                device_type=device_type,
                status=DeviceStatus.AVAILABLE,
                metadata=metadata or {},
            )
            self._devices[device_id] = device
            logger.info(f"Registered device: {name} ({device_id})")

        return True

    def unregister_device(self, device_id: str) -> bool:
        """注销设备"""
        with self._lock:
            if device_id not in self._devices:
                return False

            device = self._devices[device_id]
            if device.status == DeviceStatus.BUSY:
                logger.warning(f"Cannot unregister busy device {device_id}")
                return False

            del self._devices[device_id]
            logger.info(f"Unregistered device: {device_id}")

        return True

    def get_available_device(self) -> Optional[DeviceInfo]:
        """
        获取可用设备（加权评分算法）

        评分维度:
        - Compatibility (权重0.3): 设备与任务兼容性
        - Performance (权重0.25): 设备性能指数
        - Availability (权重0.25): 设备可用性分数
        - LoadBalance (权重0.2): 负载均衡因子
        """
        with self._lock:
            available = [d for d in self._devices.values() if d.status == DeviceStatus.AVAILABLE]

            if not available:
                return None

            # 加权评分选择最优设备
            scored_devices = []
            for device in available:
                score = self._calculate_device_score(device)
                scored_devices.append((score, device))

            # 选择得分最高的设备
            scored_devices.sort(key=lambda x: x[0], reverse=True)
            return scored_devices[0][1] if scored_devices else None

    def _calculate_device_score(self, device: DeviceInfo) -> float:
        """
        计算设备评分

        Args:
            device: 设备信息

        Returns:
            评分 (0-100)
        """
        # 1. 兼容性评分 (0.3)
        compatibility = 100.0  # 默认满分，可根据任务需求调整

        # 2. 性能评分 (0.25)
        # 基于错误次数计算：错误越多得分越低
        performance = max(0, 100 - device.error_count * 20)

        # 3. 可用性评分 (0.25)
        # 基于上次使用时间：越久远分数越高（表示休息时间更长）
        time_since_last_use = time.time() - device.last_used
        availability = min(100, time_since_last_use / 60 * 20)  # 每分钟增加20分，上限100

        # 4. 负载均衡评分 (0.2)
        # 空闲设备得满分
        load_balance = 100.0 if device.status == DeviceStatus.AVAILABLE else 0.0

        # 加权计算
        final_score = (
            compatibility * 0.30 + performance * 0.25 + availability * 0.25 + load_balance * 0.20
        )

        return final_score

    def assign_task(self, task: AnalysisTask) -> bool:
        """
        分配任务到设备

        Args:
            task: 分析任务

        Returns:
            是否成功分配
        """
        with self._lock:
            # 查找可用设备
            device = self.get_available_device()
            if not device:
                logger.warning(f"No available device for task {task.task_id}")
                return False

            # 分配任务
            device.status = DeviceStatus.BUSY
            device.current_task = task.task_id
            device.last_used = time.time()

            task.device_id = device.device_id
            task.status = "assigned"

            self._tasks[task.task_id] = task
            logger.info(f"Assigned task {task.task_id} to device {device.device_id}")

        return True

    def release_device(self, device_id: str, success: bool = True) -> None:
        """释放设备"""
        with self._lock:
            if device_id not in self._devices:
                return

            device = self._devices[device_id]

            if not success:
                device.error_count += 1
                if device.error_count >= 3:
                    device.status = DeviceStatus.ERROR
                    logger.error(f"Device {device_id} error count exceeded")
            else:
                device.status = DeviceStatus.AVAILABLE
                device.error_count = 0

            device.current_task = None
            device.last_used = time.time()

    def submit_task(
        self, apk_path: str, package_name: str, script_names: List[str], priority: int = 5
    ) -> Optional[str]:
        """
        提交分析任务

        Args:
            apk_path: APK路径
            package_name: 包名
            script_names: 脚本列表
            priority: 优先级

        Returns:
            任务ID
        """
        import uuid

        task_id = f"frida_task_{uuid.uuid4().hex[:12]}"

        task = AnalysisTask(
            task_id=task_id,
            apk_path=apk_path,
            package_name=package_name,
            script_names=script_names,
            priority=priority,
        )

        # 尝试分配任务
        if self.assign_task(task):
            return task_id

        # 没有可用设备，加入等待队列
        with self._lock:
            self._tasks[task_id] = task
            task.status = "queued"

        return task_id

    def get_task_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """获取任务状态"""
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return None

            return {
                "task_id": task.task_id,
                "status": task.status,
                "device_id": task.device_id,
                "created_at": task.created_at,
                "started_at": task.started_at,
                "completed_at": task.completed_at,
                "result": task.result,
                "error": task.error,
            }

    def get_device_status(self, device_id: str) -> Optional[Dict[str, Any]]:
        """获取设备状态"""
        with self._lock:
            device = self._devices.get(device_id)
            if not device:
                return None

            return {
                "device_id": device.device_id,
                "name": device.name,
                "type": device.device_type,
                "status": device.status.value,
                "current_task": device.current_task,
                "last_used": device.last_used,
                "error_count": device.error_count,
            }

    def get_pool_status(self) -> Dict[str, Any]:
        """获取设备池状态"""
        with self._lock:
            stats = {
                "total_devices": len(self._devices),
                "available": sum(
                    1 for d in self._devices.values() if d.status == DeviceStatus.AVAILABLE
                ),
                "busy": sum(1 for d in self._devices.values() if d.status == DeviceStatus.BUSY),
                "offline": sum(
                    1 for d in self._devices.values() if d.status == DeviceStatus.OFFLINE
                ),
                "error": sum(1 for d in self._devices.values() if d.status == DeviceStatus.ERROR),
                "total_tasks": len(self._tasks),
                "pending_tasks": sum(1 for t in self._tasks.values() if t.status == "pending"),
                "running_tasks": sum(1 for t in self._tasks.values() if t.status == "assigned"),
                "completed_tasks": sum(1 for t in self._tasks.values() if t.status == "completed"),
            }
            return stats

    def discover_devices(self) -> List[DeviceInfo]:
        """
        自动发现设备

        Returns:
            发现的设备列表
        """
        try:
            from src.infrastructure.frida.stnel_global import get_frida_module

            frida = get_frida_module()
            if frida is None:
                logger.warning("stnel (certus) not available, cannot discover devices")
                return []
            devices = frida.enumerate_devices()

            discovered = []
            for dev in devices:
                device_type = "usb" if dev.type == "usb" else "remote"
                self.register_device(
                    device_id=dev.id,
                    name=dev.name,
                    device_type=device_type,
                )
                discovered.append(
                    DeviceInfo(
                        device_id=dev.id,
                        name=dev.name,
                        device_type=device_type,
                    )
                )

            logger.info(f"Discovered {len(discovered)} devices")
            return discovered

        except Exception as e:
            logger.error(f"Error discovering devices: {e}")
            return []

    def health_check(self) -> None:
        """健康检查 - 尝试重新连接离线设备"""
        with self._lock:
            for device in self._devices.values():
                if device.status == DeviceStatus.OFFLINE:
                    # 尝试重新连接
                    try:
                        from src.infrastructure.frida.stnel_global import get_frida_module

                        frida = get_frida_module()
                        if frida is None:
                            logger.warning(
                                "stnel (certus) not available, cannot perform health check"
                            )
                            continue
                        devices = frida.enumerate_devices()
                        for dev in devices:
                            if dev.id == device.device_id:
                                device.status = DeviceStatus.AVAILABLE
                                logger.info(f"Device {device.device_id} reconnected")
                                break
                    except Exception as e:
                        logger.error(f"Health check failed for {device.device_id}: {e}")

    def get_pool_status(self) -> Dict[str, Any]:
        """获取设备池状态"""
        with self._lock:
            stats = {
                "total_devices": len(self._devices),
                "available": sum(
                    1 for d in self._devices.values() if d.status == DeviceStatus.AVAILABLE
                ),
                "busy": sum(1 for d in self._devices.values() if d.status == DeviceStatus.BUSY),
                "offline": sum(
                    1 for d in self._devices.values() if d.status == DeviceStatus.OFFLINE
                ),
                "error": sum(1 for d in self._devices.values() if d.status == DeviceStatus.ERROR),
                "total_tasks": len(self._tasks),
                "pending_tasks": sum(1 for t in self._tasks.values() if t.status == "pending"),
                "running_tasks": sum(1 for t in self._tasks.values() if t.status == "assigned"),
                "completed_tasks": sum(1 for t in self._tasks.values() if t.status == "completed"),
            }
            return stats


# 便捷函数
def create_device_pool(max_devices: int = 10, max_concurrent: int = 1) -> FridaDevicePool:
    """创建设备池"""
    config = {
        "max_devices": max_devices,
        "max_concurrent": max_concurrent,
    }
    return FridaDevicePool(config)
