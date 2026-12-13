"""
任务监控模块
----------

监控任务执行状态和错误处理。
"""

import logging
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set

from .task_definition import TaskDefinition, TaskInstance, TaskStatus
from .task_executor import TaskExecutor
from .task_manager import TaskManager


# 配置日志
logger = logging.getLogger(__name__)


class TaskMonitor:
    """
    任务监控器，用于跟踪任务状态和处理错误
    """

    def __init__(
        self,
        task_manager: TaskManager,
        task_executor: TaskExecutor,
        check_interval: float = 30.0,
        timeout_check_enabled: bool = True,
        auto_retry_enabled: bool = True,
        max_consecutive_failures: int = 3,
    ):
        """
        初始化任务监控器

        Args:
            task_manager: 任务管理器
            task_executor: 任务执行器
            check_interval: 检查间隔（秒）
            timeout_check_enabled: 是否启用超时检查
            auto_retry_enabled: 是否启用自动重试
            max_consecutive_failures: 最大连续失败次数
        """
        self.task_manager = task_manager
        self.task_executor = task_executor
        self.check_interval = check_interval
        self.timeout_check_enabled = timeout_check_enabled
        self.auto_retry_enabled = auto_retry_enabled
        self.max_consecutive_failures = max_consecutive_failures

        # 任务状态历史记录
        self.status_history: Dict[str, List[Dict[str, Any]]] = {}

        # 最近失败的任务
        self.recently_failed: Dict[str, int] = {}

        # 正在监控的任务集合
        self.monitored_tasks: Set[str] = set()

        # 停止标志
        self.stop_event = threading.Event()

        # 监控线程
        self.monitor_thread: Optional[threading.Thread] = None

        # 状态变化通知回调
        self.on_status_change: Optional[Callable[[str, TaskStatus, TaskStatus], None]] = None

        # 错误处理回调
        self.on_error_detected: Optional[Callable[[str, str], None]] = None

        # 超时处理回调
        self.on_timeout_detected: Optional[Callable[[str], None]] = None

    def start_monitoring(self) -> None:
        """启动监控"""
        if self.monitor_thread and self.monitor_thread.is_alive():
            logger.warning("监控器已经在运行中")
            return

        # 重置停止标志
        self.stop_event.clear()

        # 启动监控线程
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()

        logger.info("任务监控器已启动")

    def stop_monitoring(self, timeout: Optional[float] = None) -> None:
        """
        停止监控

        Args:
            timeout: 等待超时时间（秒）
        """
        if not self.monitor_thread or not self.monitor_thread.is_alive():
            logger.warning("监控器未运行")
            return

        # 设置停止标志
        self.stop_event.set()

        # 等待监控线程结束
        self.monitor_thread.join(timeout=timeout)

        logger.info("任务监控器已停止")

    def _monitor_loop(self) -> None:
        """监控循环"""
        logger.info("任务监控循环已启动")

        while not self.stop_event.is_set():
            try:
                # 检查正在运行的任务
                self._check_running_tasks()

                # 清理旧的历史记录
                self._cleanup_history()

                # 等待下一次检查
                time.sleep(self.check_interval)

            except Exception as e:
                logger.error(f"监控循环异常: {e}")
                # 继续循环，不让一个异常终止监控器
                time.sleep(1)

    def _check_running_tasks(self) -> None:
        """检查正在运行的任务"""
        # 获取所有运行中的任务
        running_tasks = self.task_manager.get_task_instances_by_status(TaskStatus.RUNNING)

        # 更新监控任务集合
        self.monitored_tasks = {task.id for task in running_tasks}

        # 检查每个运行中的任务
        for task_instance in running_tasks:
            try:
                # 记录状态历史
                self._update_status_history(task_instance)

                # 检查超时
                if self.timeout_check_enabled:
                    self._check_timeout(task_instance)

            except Exception as e:
                logger.error(f"检查任务异常: {task_instance.id} - {e}")

    def _update_status_history(self, task_instance: TaskInstance) -> None:
        """
        更新任务状态历史

        Args:
            task_instance: 任务实例
        """
        instance_id = task_instance.id

        # 初始化历史记录
        if instance_id not in self.status_history:
            self.status_history[instance_id] = []

        # 获取上一个记录的状态
        last_status = None
        if self.status_history[instance_id]:
            last_status = self.status_history[instance_id][-1]["status"]

        # 如果状态变化，添加新记录
        if last_status != task_instance.status:
            record = {
                "status": task_instance.status,
                "timestamp": datetime.now().isoformat(),
                "execution_time": task_instance.execution_time,
            }

            self.status_history[instance_id].append(record)

            # 调用状态变化回调
            if self.on_status_change and last_status:
                try:
                    self.on_status_change(instance_id, last_status, task_instance.status)
                except Exception as e:
                    logger.error(f"状态变化回调异常: {e}")

    def _check_timeout(self, task_instance: TaskInstance) -> None:
        """
        检查任务是否超时

        Args:
            task_instance: 任务实例
        """
        instance_id = task_instance.id

        # 检查是否有开始时间
        if not task_instance.started_at:
            return

        # 获取任务定义
        task_definition = self.task_manager.get_task_definition(task_instance.definition_id)
        if not task_definition:
            return

        # 计算运行时间
        start_time = datetime.fromisoformat(task_instance.started_at)
        current_time = datetime.now()
        running_seconds = (current_time - start_time).total_seconds()

        # 检查是否超时
        if running_seconds > task_definition.timeout:
            logger.warning(
                f"任务超时: {instance_id} (已运行 {running_seconds:.1f} 秒, 超过限制 {task_definition.timeout} 秒)"
            )

            # 调用超时回调
            if self.on_timeout_detected:
                try:
                    self.on_timeout_detected(instance_id)
                except Exception as e:
                    logger.error(f"超时回调异常: {e}")

            # 取消超时任务
            self.task_executor.cancel_task(instance_id)

            # 更新任务状态
            self.task_manager.update_task_instance_status(
                instance_id, TaskStatus.FAILED, error="任务执行超时"
            )

    def _cleanup_history(self, max_age_hours: int = 24) -> None:
        """
        清理旧的历史记录

        Args:
            max_age_hours: 最大保留时间（小时）
        """
        cutoff_time = datetime.now() - timedelta(hours=max_age_hours)

        for instance_id in list(self.status_history.keys()):
            # 检查是否有历史记录
            if not self.status_history[instance_id]:
                continue

            # 检查任务是否已完成
            task_instance = self.task_manager.get_task_instance(instance_id)
            if not task_instance or not task_instance.is_completed:
                continue

            # 检查完成时间
            if not task_instance.completed_at:
                continue

            completed_time = datetime.fromisoformat(task_instance.completed_at)

            # 如果完成时间早于截止时间，删除历史记录
            if completed_time < cutoff_time:
                del self.status_history[instance_id]

    def handle_task_failure(self, instance_id: str, error: str) -> bool:
        """
        处理任务失败

        Args:
            instance_id: 任务实例ID
            error: 错误信息

        Returns:
            是否成功处理
        """
        # 获取任务实例
        task_instance = self.task_manager.get_task_instance(instance_id)
        if not task_instance:
            logger.error(f"处理任务失败异常: 任务实例不存在 {instance_id}")
            return False

        # 记录失败次数
        if instance_id not in self.recently_failed:
            self.recently_failed[instance_id] = 0
        self.recently_failed[instance_id] += 1

        # 检查连续失败次数
        consecutive_failures = self.recently_failed[instance_id]

        # 调用错误处理回调
        if self.on_error_detected:
            try:
                self.on_error_detected(instance_id, error)
            except Exception as e:
                logger.error(f"错误处理回调异常: {e}")

        # 自动重试逻辑
        if self.auto_retry_enabled and consecutive_failures <= self.max_consecutive_failures:
            # 更新任务状态为待处理
            self.task_manager.update_task_instance_status(
                instance_id,
                TaskStatus.PENDING,
                error=f"自动重试 ({consecutive_failures}/{self.max_consecutive_failures}): {error}",
            )

            # 重新提交任务
            return self.task_executor.submit_task(instance_id)

        # 超过最大重试次数
        if consecutive_failures > self.max_consecutive_failures:
            logger.warning(
                f"任务 {instance_id} 超过最大失败次数 ({self.max_consecutive_failures})，不再重试"
            )

            # 更新任务状态为失败
            self.task_manager.update_task_instance_status(
                instance_id,
                TaskStatus.FAILED,
                error=f"超过最大重试次数 ({self.max_consecutive_failures}): {error}",
            )

        return False

    def get_task_status_history(self, instance_id: str) -> List[Dict[str, Any]]:
        """
        获取任务状态历史

        Args:
            instance_id: 任务实例ID

        Returns:
            状态历史记录列表
        """
        return self.status_history.get(instance_id, [])

    def get_task_execution_time(self, instance_id: str) -> Optional[float]:
        """
        获取任务执行时间

        Args:
            instance_id: 任务实例ID

        Returns:
            执行时间（秒），如果无法计算则返回 None
        """
        task_instance = self.task_manager.get_task_instance(instance_id)
        if not task_instance:
            return None

        return task_instance.execution_time

    def get_running_info(self) -> Dict[str, Any]:
        """
        获取运行信息

        Returns:
            运行信息字典
        """
        # 获取运行中的任务
        running_tasks = self.task_manager.get_task_instances_by_status(TaskStatus.RUNNING)

        # 计算运行时间
        running_times = {}
        for task in running_tasks:
            if task.started_at:
                start_time = datetime.fromisoformat(task.started_at)
                running_seconds = (datetime.now() - start_time).total_seconds()
                running_times[task.id] = running_seconds

        # 获取任务定义
        task_definitions = {}
        for task in running_tasks:
            definition = self.task_manager.get_task_definition(task.definition_id)
            if definition:
                task_definitions[task.id] = {
                    "name": definition.name,
                    "type": definition.type.value,
                    "timeout": definition.timeout,
                }

        return {
            "running_count": len(running_tasks),
            "running_tasks": [task.id for task in running_tasks],
            "running_times": running_times,
            "task_definitions": task_definitions,
            "monitored_count": len(self.monitored_tasks),
            "failed_count": len(self.recently_failed),
        }

    def reset_failure_count(self, instance_id: str) -> None:
        """
        重置失败计数

        Args:
            instance_id: 任务实例ID
        """
        if instance_id in self.recently_failed:
            del self.recently_failed[instance_id]
