"""
向量存储自动缩放和负载均衡模块

提供向量存储的自动缩放、负载均衡和资源管理功能。
支持基于负载自动调整服务资源，优化性能和成本。
"""

import datetime
import json
import logging
import os
import random
import threading
import time
from collections import deque
from collections.abc import Callable
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import psutil


# 导入向量存储管理器
try:
    from .vector_storage import VectorStorageManager
    from .vector_storage_monitor import MetricsCollector, OperationType, VectorStorageMonitor
except ImportError:
    # 在单独运行时可能会出现导入错误，处理这种情况
    VectorStorageManager = object
    VectorStorageMonitor = object
    MetricsCollector = object
    OperationType = object

# 导入线程安全单例
try:
    from .utils import Singleton
except ImportError:
    # 在单独运行时可能会出现导入错误，处理这种情况
    Singleton = type(
        "Singleton",
        (type,),
        {
            "__call__": lambda cls, *args, **kwargs: cls.__dict__.setdefault(
                "_instance", type.__call__(cls, *args, **kwargs)
            )
        },
    )

logger = logging.getLogger(__name__)


class ScalingPolicy(Enum):
    """缩放策略"""

    FIXED = "fixed"  # 固定资源
    REACTIVE = "reactive"  # 响应式（基于当前负载）
    PREDICTIVE = "predictive"  # 预测式（基于历史趋势）


class ResourceType(Enum):
    """资源类型"""

    CPU = "cpu"  # CPU资源
    MEMORY = "memory"  # 内存资源
    DISK = "disk"  # 磁盘资源
    NETWORK = "network"  # 网络资源


class ResourceUsage:
    """资源使用情况"""

    def __init__(self) -> None:
        """初始化资源使用情况"""
        self.cpu_percent = 0.0  # CPU使用百分比
        self.memory_percent = 0.0  # 内存使用百分比
        self.disk_percent = 0.0  # 磁盘使用百分比
        self.network_bytes = 0  # 网络使用（字节）

    def update(self) -> None:
        """更新资源使用情况"""
        try:
            # 获取CPU使用率
            self.cpu_percent = psutil.cpu_percent(interval=0.1)

            # 获取内存使用率
            memory = psutil.virtual_memory()
            self.memory_percent = memory.percent

            # 获取磁盘使用率
            disk = psutil.disk_usage("/")
            self.disk_percent = disk.percent

            # 获取网络使用（这里只是示例，实际上需要更详细的实现）
            network = psutil.net_io_counters()
            self.network_bytes = network.bytes_sent + network.bytes_recv

        except Exception as e:
            logger.error(f"更新资源使用情况时发生错误: {e}")

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            资源使用情况字典
        """
        return {
            "cpu_percent": self.cpu_percent,
            "memory_percent": self.memory_percent,
            "disk_percent": self.disk_percent,
            "network_bytes": self.network_bytes,
        }


class ScalingEvent:
    """缩放事件"""

    def __init__(
        self,
        resource_type: ResourceType,
        action: str,
        old_value: Union[int, float],
        new_value: Union[int, float],
        reason: str,
    ):
        """
        初始化缩放事件

        Args:
            resource_type: 资源类型
            action: 操作（scale_up, scale_down, no_change）
            old_value: 旧值
            new_value: 新值
            reason: 原因
        """
        self.timestamp = time.time()
        self.resource_type = resource_type
        self.action = action
        self.old_value = old_value
        self.new_value = new_value
        self.reason = reason

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            事件字典
        """
        return {
            "timestamp": self.timestamp,
            "resource_type": self.resource_type.value,
            "action": self.action,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "reason": self.reason,
        }


class ScalingConfig:
    """缩放配置"""

    def __init__(
        self,
        policy: ScalingPolicy = ScalingPolicy.REACTIVE,
        check_interval: int = 60,
        min_replicas: int = 1,
        max_replicas: int = 5,
        cpu_threshold_up: float = 70.0,
        cpu_threshold_down: float = 30.0,
        memory_threshold_up: float = 80.0,
        memory_threshold_down: float = 40.0,
        scale_up_cooldown: int = 300,
        scale_down_cooldown: int = 600,
        enable_predictive: bool = False,
    ):
        """
        初始化缩放配置

        Args:
            policy: 缩放策略
            check_interval: 检查间隔（秒）
            min_replicas: 最小副本数
            max_replicas: 最大副本数
            cpu_threshold_up: CPU使用率扩容阈值（百分比）
            cpu_threshold_down: CPU使用率缩容阈值（百分比）
            memory_threshold_up: 内存使用率扩容阈值（百分比）
            memory_threshold_down: 内存使用率缩容阈值（百分比）
            scale_up_cooldown: 扩容冷却时间（秒）
            scale_down_cooldown: 缩容冷却时间（秒）
            enable_predictive: 是否启用预测式缩放
        """
        self.policy = policy
        self.check_interval = check_interval
        self.min_replicas = min_replicas
        self.max_replicas = max_replicas
        self.cpu_threshold_up = cpu_threshold_up
        self.cpu_threshold_down = cpu_threshold_down
        self.memory_threshold_up = memory_threshold_up
        self.memory_threshold_down = memory_threshold_down
        self.scale_up_cooldown = scale_up_cooldown
        self.scale_down_cooldown = scale_down_cooldown
        self.enable_predictive = enable_predictive

    @classmethod
    def from_dict(cls, config_dict: Dict[str, Any]) -> "ScalingConfig":
        """
        从字典创建配置

        Args:
            config_dict: 配置字典

        Returns:
            缩放配置
        """
        policy_str = config_dict.get("policy", "reactive")
        policy = ScalingPolicy.REACTIVE  # 默认为响应式

        if policy_str == "fixed":
            policy = ScalingPolicy.FIXED
        elif policy_str == "predictive":
            policy = ScalingPolicy.PREDICTIVE

        return cls(
            policy=policy,
            check_interval=config_dict.get("check_interval", 60),
            min_replicas=config_dict.get("min_replicas", 1),
            max_replicas=config_dict.get("max_replicas", 5),
            cpu_threshold_up=config_dict.get("cpu_threshold_up", 70.0),
            cpu_threshold_down=config_dict.get("cpu_threshold_down", 30.0),
            memory_threshold_up=config_dict.get("memory_threshold_up", 80.0),
            memory_threshold_down=config_dict.get("memory_threshold_down", 40.0),
            scale_up_cooldown=config_dict.get("scale_up_cooldown", 300),
            scale_down_cooldown=config_dict.get("scale_down_cooldown", 600),
            enable_predictive=config_dict.get("enable_predictive", False),
        )

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            配置字典
        """
        return {
            "policy": self.policy.value,
            "check_interval": self.check_interval,
            "min_replicas": self.min_replicas,
            "max_replicas": self.max_replicas,
            "cpu_threshold_up": self.cpu_threshold_up,
            "cpu_threshold_down": self.cpu_threshold_down,
            "memory_threshold_up": self.memory_threshold_up,
            "memory_threshold_down": self.memory_threshold_down,
            "scale_up_cooldown": self.scale_up_cooldown,
            "scale_down_cooldown": self.scale_down_cooldown,
            "enable_predictive": self.enable_predictive,
        }


class LoadBalancer:
    """负载均衡器"""

    def __init__(self, replicas: List[Any] = None) -> None:
        """
        初始化负载均衡器

        Args:
            replicas: 副本列表
        """
        self.replicas = replicas or []
        self.current_index = 0
        self.lock = threading.Lock()

    def add_replica(self, replica: Any) -> None:
        """
        添加副本

        Args:
            replica: 副本
        """
        with self.lock:
            self.replicas.append(replica)

    def remove_replica(self, replica: Any) -> bool:
        """
        移除副本

        Args:
            replica: 副本

        Returns:
            是否成功移除
        """
        with self.lock:
            try:
                self.replicas.remove(replica)
                return True
            except ValueError:
                return False

    def get_next_replica(self) -> Optional[Any]:
        """
        获取下一个副本（轮询策略）

        Returns:
            副本或None
        """
        with self.lock:
            if not self.replicas:
                return None

            replica = self.replicas[self.current_index]
            self.current_index = (self.current_index + 1) % len(self.replicas)
            return replica

    def get_random_replica(self) -> Optional[Any]:
        """
        获取随机副本

        Returns:
            副本或None
        """
        with self.lock:
            if not self.replicas:
                return None

            return random.choice(self.replicas)

    def get_replica_count(self) -> int:
        """
        获取副本数量

        Returns:
            副本数量
        """
        with self.lock:
            return len(self.replicas)


class VectorStorageScaler(metaclass=Singleton):
    """
    向量存储自动缩放器

    基于负载自动调整向量存储服务资源，优化性能和成本。
    """

    def __init__(
        self,
        vector_storage: VectorStorageManager = None,
        vector_monitor: VectorStorageMonitor = None,
        config: ScalingConfig = None,
        metrics_history_length: int = 100,
        enable_scaling: bool = True,
        scaling_log_path: Optional[str] = "./scaling_logs",
    ):
        """
        初始化向量存储自动缩放器

        Args:
            vector_storage: 向量存储管理器
            vector_monitor: 向量存储监控器
            config: 缩放配置
            metrics_history_length: 指标历史长度
            enable_scaling: 是否启用自动缩放
            scaling_log_path: 缩放日志路径
        """
        self.vector_storage = vector_storage
        self.vector_monitor = vector_monitor
        self.config = config or ScalingConfig()
        self.metrics_history_length = metrics_history_length
        self.enable_scaling = enable_scaling
        self.scaling_log_path = scaling_log_path

        # 初始化负载均衡器
        self.load_balancer = LoadBalancer()
        if vector_storage:
            self.load_balancer.add_replica(vector_storage)

        # 资源使用情况
        self.resource_usage = ResourceUsage()

        # 副本数量和资源使用历史
        self.replicas_history = deque(maxlen=metrics_history_length)
        self.cpu_usage_history = deque(maxlen=metrics_history_length)
        self.memory_usage_history = deque(maxlen=metrics_history_length)

        # 上次缩放时间
        self.last_scale_up_time = 0
        self.last_scale_down_time = 0

        # 缩放事件历史
        self.scaling_events = deque(maxlen=metrics_history_length)

        # 缩放检查线程
        self.scaling_thread = None
        self.stop_event = threading.Event()

        # 如果启用自动缩放，启动缩放检查线程
        if enable_scaling:
            self._start_scaling_check()

    def _start_scaling_check(self) -> None:
        """启动缩放检查线程"""

        def check_scaling() -> None:
            while not self.stop_event.is_set():
                try:
                    self._check_scaling()
                except Exception as e:
                    logger.error(f"检查缩放时发生错误: {e}")

                # 等待检查间隔
                self.stop_event.wait(self.config.check_interval)

        self.scaling_thread = threading.Thread(target=check_scaling, daemon=True)
        self.scaling_thread.start()

    def _check_scaling(self) -> None:
        """检查是否需要缩放"""
        # 如果策略是固定资源，则不进行自动缩放
        if self.config.policy == ScalingPolicy.FIXED:
            return

        # 更新资源使用情况
        self.resource_usage.update()

        # 记录资源使用历史
        current_time = time.time()
        self.replicas_history.append((current_time, self.load_balancer.get_replica_count()))
        self.cpu_usage_history.append((current_time, self.resource_usage.cpu_percent))
        self.memory_usage_history.append((current_time, self.resource_usage.memory_percent))

        # 获取当前副本数
        current_replicas = self.load_balancer.get_replica_count()

        # 检查是否需要扩容
        if self._should_scale_up(current_replicas):
            self._scale_up(current_replicas)

        # 检查是否需要缩容
        elif self._should_scale_down(current_replicas):
            self._scale_down(current_replicas)

    def _should_scale_up(self, current_replicas: int) -> bool:
        """
        检查是否需要扩容

        Args:
            current_replicas: 当前副本数

        Returns:
            是否需要扩容
        """
        # 如果已达到最大副本数，则不扩容
        if current_replicas >= self.config.max_replicas:
            return False

        # 检查冷却时间
        current_time = time.time()
        if current_time - self.last_scale_up_time < self.config.scale_up_cooldown:
            return False

        # 检查CPU使用率
        if self.resource_usage.cpu_percent >= self.config.cpu_threshold_up:
            return True

        # 检查内存使用率
        if self.resource_usage.memory_percent >= self.config.memory_threshold_up:
            return True

        # 如果启用预测式缩放，还可以基于趋势预测是否需要扩容
        if self.config.enable_predictive and self._predict_scale_up_needed():
            return True

        return False

    def _should_scale_down(self, current_replicas: int) -> bool:
        """
        检查是否需要缩容

        Args:
            current_replicas: 当前副本数

        Returns:
            是否需要缩容
        """
        # 如果已达到最小副本数，则不缩容
        if current_replicas <= self.config.min_replicas:
            return False

        # 检查冷却时间
        current_time = time.time()
        if current_time - self.last_scale_down_time < self.config.scale_down_cooldown:
            return False

        # 检查CPU使用率
        if self.resource_usage.cpu_percent <= self.config.cpu_threshold_down:
            return True

        # 检查内存使用率
        if self.resource_usage.memory_percent <= self.config.memory_threshold_down:
            return True

        # 如果启用预测式缩放，还可以基于趋势预测是否需要缩容
        if self.config.enable_predictive and self._predict_scale_down_needed():
            return True

        return False

    def _predict_scale_up_needed(self) -> bool:
        """
        预测是否需要扩容

        Returns:
            是否需要扩容
        """
        # 简单的线性预测
        if len(self.cpu_usage_history) < 5:
            return False

        # 获取最近几个CPU使用率
        recent_cpu = [cpu for _, cpu in list(self.cpu_usage_history)[-5:]]

        # 计算趋势
        trend = 0
        for i in range(1, len(recent_cpu)):
            trend += recent_cpu[i] - recent_cpu[i - 1]

        # 如果趋势明显上升，且预测下一个值会超过阈值，则扩容
        trend_per_step = trend / (len(recent_cpu) - 1)
        predicted_next = recent_cpu[-1] + trend_per_step

        return predicted_next >= self.config.cpu_threshold_up

    def _predict_scale_down_needed(self) -> bool:
        """
        预测是否需要缩容

        Returns:
            是否需要缩容
        """
        # 简单的线性预测
        if len(self.cpu_usage_history) < 5:
            return False

        # 获取最近几个CPU使用率
        recent_cpu = [cpu for _, cpu in list(self.cpu_usage_history)[-5:]]

        # 计算趋势
        trend = 0
        for i in range(1, len(recent_cpu)):
            trend += recent_cpu[i] - recent_cpu[i - 1]

        # 如果趋势明显下降，且预测下一个值会低于阈值，则缩容
        trend_per_step = trend / (len(recent_cpu) - 1)
        predicted_next = recent_cpu[-1] + trend_per_step

        return predicted_next <= self.config.cpu_threshold_down

    def _scale_up(self, current_replicas: int) -> None:
        """
        扩容

        Args:
            current_replicas: 当前副本数
        """
        try:
            # 计算新副本数
            new_replicas = min(current_replicas + 1, self.config.max_replicas)

            # 如果副本数没有变化，则不进行操作
            if new_replicas == current_replicas:
                return

            # 记录扩容原因
            reason = "CPU使用率已达到扩容阈值"
            if self.resource_usage.memory_percent >= self.config.memory_threshold_up:
                reason = "内存使用率已达到扩容阈值"
            elif self.config.enable_predictive and self._predict_scale_up_needed():
                reason = "预测CPU使用率趋势将达到扩容阈值"

            # 创建新副本（这里是示例，实际上需要根据具体实现创建副本）
            for _ in range(new_replicas - current_replicas):
                self._create_replica()

            # 更新上次扩容时间
            self.last_scale_up_time = time.time()

            # 记录扩容事件
            event = ScalingEvent(
                resource_type=ResourceType.CPU,
                action="scale_up",
                old_value=current_replicas,
                new_value=new_replicas,
                reason=reason,
            )
            self.scaling_events.append(event)

            # 记录日志
            logger.info(f"扩容: {current_replicas} -> {new_replicas}, 原因: {reason}")

            # 保存事件日志
            self._save_scaling_event(event)

        except Exception as e:
            logger.error(f"扩容时发生错误: {e}")

    def _scale_down(self, current_replicas: int) -> None:
        """
        缩容

        Args:
            current_replicas: 当前副本数
        """
        try:
            # 计算新副本数
            new_replicas = max(current_replicas - 1, self.config.min_replicas)

            # 如果副本数没有变化，则不进行操作
            if new_replicas == current_replicas:
                return

            # 记录缩容原因
            reason = "CPU使用率已低于缩容阈值"
            if self.resource_usage.memory_percent <= self.config.memory_threshold_down:
                reason = "内存使用率已低于缩容阈值"
            elif self.config.enable_predictive and self._predict_scale_down_needed():
                reason = "预测CPU使用率趋势将低于缩容阈值"

            # 移除副本（这里是示例，实际上需要根据具体实现移除副本）
            for _ in range(current_replicas - new_replicas):
                self._remove_replica()

            # 更新上次缩容时间
            self.last_scale_down_time = time.time()

            # 记录缩容事件
            event = ScalingEvent(
                resource_type=ResourceType.CPU,
                action="scale_down",
                old_value=current_replicas,
                new_value=new_replicas,
                reason=reason,
            )
            self.scaling_events.append(event)

            # 记录日志
            logger.info(f"缩容: {current_replicas} -> {new_replicas}, 原因: {reason}")

            # 保存事件日志
            self._save_scaling_event(event)

        except Exception as e:
            logger.error(f"缩容时发生错误: {e}")

    def _create_replica(self) -> bool:
        """
        创建副本

        Returns:
            是否成功创建
        """
        try:
            # 这里是示例，实际上需要根据具体实现创建副本
            # 例如，可以创建新的向量存储管理器实例
            if self.vector_storage:
                # 创建新的向量存储管理器副本
                new_replica = self._clone_vector_storage(self.vector_storage)

                # 添加到负载均衡器
                self.load_balancer.add_replica(new_replica)

                logger.info(
                    f"创建了新的向量存储副本，当前副本数: {self.load_balancer.get_replica_count()}"
                )
                return True

            return False

        except Exception as e:
            logger.error(f"创建副本时发生错误: {e}")
            return False

    def _remove_replica(self) -> bool:
        """
        移除副本

        Returns:
            是否成功移除
        """
        try:
            # 这里是示例，实际上需要根据具体实现移除副本
            if self.load_balancer.get_replica_count() > 1:
                # 获取最后一个副本
                with self.load_balancer.lock:
                    replica = self.load_balancer.replicas[-1]

                # 从负载均衡器中移除
                result = self.load_balancer.remove_replica(replica)

                # 关闭副本
                self._close_vector_storage(replica)

                logger.info(
                    f"移除了向量存储副本，当前副本数: {self.load_balancer.get_replica_count()}"
                )
                return result

            return False

        except Exception as e:
            logger.error(f"移除副本时发生错误: {e}")
            return False

    def _clone_vector_storage(self, original: VectorStorageManager) -> Any:
        """
        克隆向量存储管理器

        Args:
            original: 原始向量存储管理器

        Returns:
            克隆的向量存储管理器
        """
        # 实际上需要根据具体实现克隆向量存储管理器
        # 这里仅作示例
        return original

    def _close_vector_storage(self, replica: Any) -> None:
        """
        关闭向量存储管理器

        Args:
            replica: 向量存储管理器
        """
        # 实际上需要根据具体实现关闭向量存储管理器
        # 这里仅作示例
        pass

    def _save_scaling_event(self, event: ScalingEvent) -> None:
        """
        保存缩放事件

        Args:
            event: 缩放事件
        """
        if not self.scaling_log_path:
            return

        try:
            # 确保日志目录存在
            os.makedirs(self.scaling_log_path, exist_ok=True)

            # 获取日期
            today = datetime.datetime.now().strftime("%Y%m%d")

            # 日志文件路径
            log_file = os.path.join(self.scaling_log_path, f"scaling_events_{today}.json")

            # 读取现有日志
            events = []
            if os.path.exists(log_file):
                try:
                    with open(log_file, encoding="utf-8") as f:
                        events = json.load(f)
                except Exception:
                    events = []

            # 添加新事件
            events.append(event.to_dict())

            # 写入日志
            with open(log_file, "w", encoding="utf-8") as f:
                json.dump(events, f, indent=2)

        except Exception as e:
            logger.error(f"保存缩放事件时发生错误: {e}")

    def get_scaling_events(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        获取最近的缩放事件

        Args:
            limit: 返回数量限制

        Returns:
            缩放事件列表
        """
        events = list(self.scaling_events)[-limit:]
        return [event.to_dict() for event in events]

    def get_resource_usage_history(
        self, resource_type: str = "cpu", limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        获取资源使用历史

        Args:
            resource_type: 资源类型（cpu, memory, replicas）
            limit: 返回数量限制

        Returns:
            资源使用历史
        """
        if resource_type == "cpu":
            data = list(self.cpu_usage_history)[-limit:]
            return [{"timestamp": ts, "value": val} for ts, val in data]
        if resource_type == "memory":
            data = list(self.memory_usage_history)[-limit:]
            return [{"timestamp": ts, "value": val} for ts, val in data]
        if resource_type == "replicas":
            data = list(self.replicas_history)[-limit:]
            return [{"timestamp": ts, "value": val} for ts, val in data]
        return []

    def get_scaling_status(self) -> Dict[str, Any]:
        """
        获取缩放状态

        Returns:
            缩放状态
        """
        return {
            "policy": self.config.policy.value,
            "current_replicas": self.load_balancer.get_replica_count(),
            "min_replicas": self.config.min_replicas,
            "max_replicas": self.config.max_replicas,
            "cpu_usage": self.resource_usage.cpu_percent,
            "memory_usage": self.resource_usage.memory_percent,
            "cpu_threshold_up": self.config.cpu_threshold_up,
            "cpu_threshold_down": self.config.cpu_threshold_down,
            "memory_threshold_up": self.config.memory_threshold_up,
            "memory_threshold_down": self.config.memory_threshold_down,
            "last_scale_up_time": self.last_scale_up_time,
            "last_scale_down_time": self.last_scale_down_time,
            "scale_up_cooldown": self.config.scale_up_cooldown,
            "scale_down_cooldown": self.config.scale_down_cooldown,
            "enable_predictive": self.config.enable_predictive,
        }

    def update_config(self, config: ScalingConfig) -> None:
        """
        更新配置

        Args:
            config: 新配置
        """
        self.config = config
        logger.info(f"更新缩放配置: {config.to_dict()}")

    def stop(self) -> None:
        """停止自动缩放"""
        if self.scaling_thread and self.scaling_thread.is_alive():
            self.stop_event.set()
            self.scaling_thread.join(timeout=5)
            logger.info("停止自动缩放")


# 单元测试
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建缩放配置
    config = ScalingConfig(
        policy=ScalingPolicy.REACTIVE,
        check_interval=5,  # 为了测试，缩短检查间隔
        min_replicas=1,
        max_replicas=3,
        cpu_threshold_up=50.0,  # 降低阈值便于测试
        cpu_threshold_down=20.0,
        scale_up_cooldown=10,  # 为了测试，缩短冷却时间
        scale_down_cooldown=10,
    )

    # 创建自动缩放器
    scaler = VectorStorageScaler(
        config=config, enable_scaling=True, scaling_log_path="./scaling_logs"
    )

    # 打印初始状态
    print("初始状态:", scaler.get_scaling_status())

    # 运行一段时间
    try:
        print("按Ctrl+C停止...")
        while True:
            time.sleep(5)
            status = scaler.get_scaling_status()
            print(
                f"当前状态: 副本数={status['current_replicas']}, CPU={status['cpu_usage']:.1f}%, MEM={status['memory_usage']:.1f}%"
            )
    except KeyboardInterrupt:
        pass

    # 停止自动缩放
    scaler.stop()
    print("已停止自动缩放")
