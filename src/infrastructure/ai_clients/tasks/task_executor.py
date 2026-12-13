"""
任务执行引擎
----------

负责任务的调度和执行。
"""

import asyncio
import logging
import threading
import time
import traceback
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from queue import Empty, PriorityQueue
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..prompts.template_processor import TemplateProcessor
from .task_definition import TaskDefinition, TaskInstance, TaskPriority, TaskStatus, TaskType
from .task_manager import TaskManager


# 配置日志
logger = logging.getLogger(__name__)


class TaskExecutionContext:
    """任务执行上下文"""

    def __init__(
        self,
        instance: TaskInstance,
        definition: TaskDefinition,
        parameters: Dict[str, Any],
        template_processor: Optional[TemplateProcessor] = None,
    ):
        """
        初始化任务执行上下文

        Args:
            instance: 任务实例
            definition: 任务定义
            parameters: 任务参数
            template_processor: 提示模板处理器（可选）
        """
        self.instance = instance
        self.definition = definition
        self.parameters = parameters
        self.template_processor = template_processor
        self.start_time = time.time()
        self.results: Dict[str, Any] = {}
        self.logs: List[str] = []
        self.error: Optional[str] = None
        self.task_specific_data: Dict[str, Any] = {}

    def log(self, message: str) -> None:
        """
        添加日志消息

        Args:
            message: 日志消息
        """
        timestamp = datetime.now().isoformat()
        log_entry = f"[{timestamp}] {message}"
        self.logs.append(log_entry)
        logger.debug(f"Task {self.instance.id}: {message}")

    def set_result(self, key: str, value: Any) -> None:
        """
        设置结果

        Args:
            key: 结果键
            value: 结果值
        """
        self.results[key] = value

    def set_error(self, error: str) -> None:
        """
        设置错误信息

        Args:
            error: 错误信息
        """
        self.error = error
        self.log(f"ERROR: {error}")

    def get_execution_time(self) -> float:
        """
        获取执行时间（秒）

        Returns:
            执行时间
        """
        return time.time() - self.start_time

    def is_timeout(self) -> bool:
        """
        检查是否超时

        Returns:
            是否超时
        """
        return self.get_execution_time() > self.definition.timeout

    def render_prompt(self, template_id: Optional[str] = None) -> Optional[str]:
        """
        渲染提示

        Args:
            template_id: 模板ID（默认使用任务定义中的模板）

        Returns:
            渲染后的提示文本
        """
        if not self.template_processor:
            self.log("Warning: No template processor available")
            return None

        template_id = template_id or self.definition.template_id
        if not template_id:
            self.log("Warning: No template ID specified")
            return None

        model = self.definition.model

        return self.template_processor.render_template(template_id, self.parameters, model)


class TaskQueueItem:
    """任务队列项，用于优先级队列"""

    def __init__(self, instance_id: str, priority: int, timestamp: float) -> None:
        """
        初始化任务队列项

        Args:
            instance_id: 任务实例ID
            priority: 优先级（数值越大优先级越高）
            timestamp: 时间戳
        """
        self.instance_id = instance_id
        self.priority = priority
        self.timestamp = timestamp

    def __lt__(self, other: Any) -> Any:
        """
        比较优先级，用于优先级队列排序

        首先按优先级排序，优先级相同时按时间戳排序（先进先出）
        """
        if self.priority != other.priority:
            return self.priority > other.priority  # 优先级数值大的先执行
        return self.timestamp < other.timestamp  # 时间戳小的先执行


class TaskExecutor:
    """任务执行引擎"""

    def __init__(
        self,
        task_manager: TaskManager,
        template_processor: Optional[TemplateProcessor] = None,
        max_workers: int = 5,
        poll_interval: float = 1.0,
    ):
        """
        初始化任务执行引擎

        Args:
            task_manager: 任务管理器
            template_processor: 提示模板处理器（可选）
            max_workers: 最大工作线程数
            poll_interval: 轮询间隔（秒）
        """
        self.task_manager = task_manager
        self.template_processor = template_processor
        self.max_workers = max_workers
        self.poll_interval = poll_interval

        # 任务处理器映射表
        self.task_handlers: Dict[TaskType, Callable] = {}

        # 任务队列
        self.task_queue = PriorityQueue()

        # 运行中的任务集合
        self.running_tasks: Set[str] = set()

        # 线程池
        self.thread_pool = ThreadPoolExecutor(max_workers=max_workers)

        # 停止标志
        self.stop_event = threading.Event()

        # 调度线程
        self.scheduler_thread: Optional[threading.Thread] = None

        # 事件钩子
        self.on_task_started: Optional[Callable[[TaskInstance, TaskDefinition], None]] = None
        self.on_task_completed: Optional[
            Callable[[TaskInstance, TaskDefinition, Dict[str, Any]], None]
        ] = None
        self.on_task_failed: Optional[Callable[[TaskInstance, TaskDefinition, str], None]] = None

    def register_task_handler(
        self, task_type: Union[str, TaskDefinition], handler: Callable
    ) -> None:
        """
        注册任务处理器

        Args:
            task_type: 任务类型或任务定义
            handler: 处理函数，接受 TaskExecutionContext 参数，返回结果字典
        """
        # 处理任务定义类型
        if isinstance(task_type, str):
            try:
                task_type = TaskType(task_type)
            except ValueError:
                logger.error(f"无效的任务类型: {task_type}")
                return
        elif isinstance(task_type, TaskDefinition):
            task_type = task_type.type

        self.task_handlers[task_type] = handler
        logger.info(f"已注册任务处理器: {task_type.value}")

    def get_handler_for_task(self, task_definition: TaskDefinition) -> Optional[Callable]:
        """
        获取任务处理器

        Args:
            task_definition: 任务定义

        Returns:
            任务处理函数，如不存在则返回 None
        """
        return self.task_handlers.get(task_definition.type)

    def submit_task(self, instance_id: str) -> bool:
        """
        提交任务到执行队列

        Args:
            instance_id: 任务实例ID

        Returns:
            是否成功提交
        """
        # 获取任务实例
        task_instance = self.task_manager.get_task_instance(instance_id)
        if not task_instance:
            logger.error(f"提交任务失败: 任务实例不存在 {instance_id}")
            return False

        # 检查任务是否已经在队列中
        if task_instance.status not in (TaskStatus.PENDING, TaskStatus.FAILED):
            logger.warning(
                f"任务已经在处理中或已完成: {instance_id} (状态: {task_instance.status.value})"
            )
            return False

        # 检查依赖是否满足
        task_definition = self.task_manager.get_task_definition(task_instance.definition_id)
        if not task_definition:
            logger.error(f"提交任务失败: 任务定义不存在 {task_instance.definition_id}")
            return False

        # 检查处理器是否存在
        if task_definition.type not in self.task_handlers:
            logger.error(f"提交任务失败: 未注册处理器 {task_definition.type.value}")
            return False

        # 确定任务优先级
        priority = (
            task_instance.priority_override.value
            if task_instance.priority_override
            else task_definition.priority.value
        )

        # 创建队列项
        queue_item = TaskQueueItem(
            instance_id=instance_id, priority=priority, timestamp=time.time()
        )

        # 添加到队列
        self.task_queue.put(queue_item)

        # 更新任务状态
        self.task_manager.update_task_instance_status(instance_id, TaskStatus.SCHEDULED)

        logger.info(f"已提交任务: {instance_id} (优先级: {priority})")
        return True

    def execute_task(self, instance_id: str) -> Dict[str, Any]:
        """
        执行任务

        Args:
            instance_id: 任务实例ID

        Returns:
            任务结果
        """
        # 获取任务实例和定义
        task_instance = self.task_manager.get_task_instance(instance_id)
        if not task_instance:
            raise ValueError(f"任务实例不存在: {instance_id}")

        task_definition = self.task_manager.get_task_definition(task_instance.definition_id)
        if not task_definition:
            raise ValueError(f"任务定义不存在: {task_instance.definition_id}")

        # 获取处理器
        handler = self.get_handler_for_task(task_definition)
        if not handler:
            raise ValueError(f"任务处理器不存在: {task_definition.type.value}")

        # 更新任务状态
        self.task_manager.update_task_instance_status(instance_id, TaskStatus.RUNNING)

        # 记录开始执行
        start_time = time.time()
        task_instance.started_at = datetime.now().isoformat()

        # 添加到运行集合
        self.running_tasks.add(instance_id)

        # 调用开始事件钩子
        if self.on_task_started:
            try:
                self.on_task_started(task_instance, task_definition)
            except Exception as e:
                logger.error(f"任务开始事件钩子失败: {e}")

        try:
            # 创建执行上下文
            context = TaskExecutionContext(
                instance=task_instance,
                definition=task_definition,
                parameters=task_instance.parameters,
                template_processor=self.template_processor,
            )

            # 调用处理函数
            results = handler(context)

            # 如果处理函数没有返回结果，使用上下文中的结果
            if results is None:
                results = context.results

            # 更新任务状态
            self.task_manager.update_task_instance_status(
                instance_id, TaskStatus.COMPLETED, results=results
            )

            # 计算执行时间
            execution_time = time.time() - start_time
            logger.info(f"任务完成: {instance_id} (耗时: {execution_time:.2f}秒)")

            # 调用完成事件钩子
            if self.on_task_completed:
                try:
                    self.on_task_completed(task_instance, task_definition, results)
                except Exception as e:
                    logger.error(f"任务完成事件钩子失败: {e}")

            return results

        except Exception as e:
            # 任务执行失败
            error_message = str(e)
            stack_trace = traceback.format_exc()
            logger.error(f"任务执行失败: {instance_id} - {error_message}\n{stack_trace}")

            # 更新任务状态
            self.task_manager.update_task_instance_status(
                instance_id, TaskStatus.FAILED, error=f"{error_message}\n{stack_trace}"
            )

            # 调用失败事件钩子
            if self.on_task_failed:
                try:
                    self.on_task_failed(task_instance, task_definition, error_message)
                except Exception as hook_error:
                    logger.error(f"任务失败事件钩子失败: {hook_error}")

            # 检查是否需要重试
            if task_instance.retry_count < task_definition.max_retries:
                # 增加重试计数
                task_instance.retry_count += 1
                logger.info(f"任务将重试: {instance_id} (第 {task_instance.retry_count} 次重试)")

                # 重新提交到队列
                time.sleep(1)  # 等待一秒再重试
                self.submit_task(instance_id)

            return {"error": error_message}

        finally:
            # 从运行集合中移除
            self.running_tasks.discard(instance_id)

    def _scheduler_loop(self) -> None:
        """调度器循环"""
        logger.info("任务调度器已启动")

        while not self.stop_event.is_set():
            try:
                # 检查是否有可用的工作线程
                if len(self.running_tasks) >= self.max_workers:
                    # 所有工作线程都在运行中，等待
                    time.sleep(self.poll_interval)
                    continue

                # 尝试从队列获取下一个任务
                try:
                    queue_item = self.task_queue.get(block=True, timeout=self.poll_interval)
                except Empty:
                    # 队列为空，继续等待
                    continue

                # 获取任务实例ID
                instance_id = queue_item.instance_id

                # 检查任务实例是否存在
                task_instance = self.task_manager.get_task_instance(instance_id)
                if not task_instance:
                    logger.warning(f"任务实例不存在: {instance_id}")
                    continue

                # 检查任务状态
                if task_instance.status != TaskStatus.SCHEDULED:
                    logger.warning(
                        f"任务状态不是已调度: {instance_id} (状态: {task_instance.status.value})"
                    )
                    continue

                # 提交任务到线程池
                self.thread_pool.submit(self.execute_task, instance_id)

            except Exception as e:
                logger.error(f"调度器循环异常: {e}")
                # 继续循环，不让一个异常终止调度器
                time.sleep(1)

    def start(self) -> None:
        """启动任务执行引擎"""
        if self.scheduler_thread and self.scheduler_thread.is_alive():
            logger.warning("任务执行引擎已经在运行中")
            return

        # 重置停止标志
        self.stop_event.clear()

        # 启动调度线程
        self.scheduler_thread = threading.Thread(target=self._scheduler_loop, daemon=True)
        self.scheduler_thread.start()

        logger.info("任务执行引擎已启动")

    def stop(self, wait_for_completion: bool = True, timeout: Optional[float] = None) -> None:
        """
        停止任务执行引擎

        Args:
            wait_for_completion: 是否等待所有任务完成
            timeout: 等待超时时间（秒）
        """
        if not self.scheduler_thread or not self.scheduler_thread.is_alive():
            logger.warning("任务执行引擎未运行")
            return

        # 设置停止标志
        self.stop_event.set()

        # 等待调度线程结束
        self.scheduler_thread.join(timeout=timeout)

        if wait_for_completion:
            # 等待所有运行中的任务完成
            self.thread_pool.shutdown(wait=True, timeout=timeout)
        else:
            # 立即关闭线程池
            self.thread_pool.shutdown(wait=False)

        logger.info("任务执行引擎已停止")

    def get_queue_size(self) -> int:
        """
        获取队列中的任务数量

        Returns:
            队列大小
        """
        return self.task_queue.qsize()

    def get_running_count(self) -> int:
        """
        获取正在运行的任务数量

        Returns:
            运行中的任务数量
        """
        return len(self.running_tasks)

    def clear_queue(self) -> int:
        """
        清空任务队列

        Returns:
            清除的任务数量
        """
        count = 0
        # 尝试清空队列
        while not self.task_queue.empty():
            try:
                self.task_queue.get(block=False)
                count += 1
            except Empty:
                break

        logger.info(f"已清空任务队列, 共清除 {count} 个任务")
        return count

    def pause_task(self, instance_id: str) -> bool:
        """
        暂停任务

        Args:
            instance_id: 任务实例ID

        Returns:
            是否成功暂停
        """
        # 获取任务实例
        task_instance = self.task_manager.get_task_instance(instance_id)
        if not task_instance:
            logger.error(f"暂停任务失败: 任务实例不存在 {instance_id}")
            return False

        # 检查任务状态
        if task_instance.status != TaskStatus.RUNNING:
            logger.warning(
                f"无法暂停非运行中的任务: {instance_id} (状态: {task_instance.status.value})"
            )
            return False

        # 更新任务状态
        self.task_manager.update_task_instance_status(instance_id, TaskStatus.PAUSED)

        logger.info(f"已暂停任务: {instance_id}")
        return True

    def resume_task(self, instance_id: str) -> bool:
        """
        恢复任务

        Args:
            instance_id: 任务实例ID

        Returns:
            是否成功恢复
        """
        # 获取任务实例
        task_instance = self.task_manager.get_task_instance(instance_id)
        if not task_instance:
            logger.error(f"恢复任务失败: 任务实例不存在 {instance_id}")
            return False

        # 检查任务状态
        if task_instance.status != TaskStatus.PAUSED:
            logger.warning(
                f"无法恢复非暂停的任务: {instance_id} (状态: {task_instance.status.value})"
            )
            return False

        # 重新提交任务
        return self.submit_task(instance_id)

    def cancel_task(self, instance_id: str) -> bool:
        """
        取消任务

        Args:
            instance_id: 任务实例ID

        Returns:
            是否成功取消
        """
        # 获取任务实例
        task_instance = self.task_manager.get_task_instance(instance_id)
        if not task_instance:
            logger.error(f"取消任务失败: 任务实例不存在 {instance_id}")
            return False

        # 检查任务状态
        if task_instance.is_completed:
            logger.warning(
                f"无法取消已完成的任务: {instance_id} (状态: {task_instance.status.value})"
            )
            return False

        # 更新任务状态
        self.task_manager.update_task_instance_status(instance_id, TaskStatus.CANCELLED)

        logger.info(f"已取消任务: {instance_id}")
        return True

    def register_default_handlers(self) -> None:
        """注册默认任务处理器"""
        # 这里可以注册通用的任务处理器
        pass
