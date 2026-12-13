"""
模型微调管理系统
-------------

提供全面的模型微调管理功能，包括自动和手动微调流程，参数管理，性能数据收集和评估。
该系统负责协调微调任务、管理模型生命周期，以及基于性能数据进行智能决策。
"""

import asyncio
import json
import logging
import os
import tempfile
import threading
import time
import traceback
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..evaluation.content_evaluator import ContentEvaluator
from ..evaluation.evaluation_framework import EvaluationFramework
from ..evaluation.security_evaluator import SecurityEvaluator

# 导入相关组件
from ..learning.optimized_tuning import ModelMetrics, OptimizedModelTuner


# 配置日志
logger = logging.getLogger(__name__)


class TuningStatus(Enum):
    """微调状态"""

    IDLE = "idle"  # 空闲
    PREPARING = "preparing"  # 准备中
    RUNNING = "running"  # 运行中
    EVALUATING = "evaluating"  # 评估中
    SUCCEEDED = "succeeded"  # 成功
    FAILED = "failed"  # 失败
    CANCELED = "canceled"  # 取消


class TuningMode(Enum):
    """微调模式"""

    MANUAL = "manual"  # 手动微调
    SCHEDULED = "scheduled"  # 定时微调
    AUTO = "auto"  # 自动微调（基于性能指标）
    CONTINUOUS = "continuous"  # 持续微调（滚动更新）


class TuningPriority(Enum):
    """微调优先级"""

    LOW = 0  # 低优先级
    NORMAL = 1  # 普通优先级
    HIGH = 2  # 高优先级
    CRITICAL = 3  # 关键优先级


@dataclass
class TuningTask:
    """微调任务定义"""

    task_id: str
    """任务ID"""

    name: str
    """任务名称"""

    description: str
    """任务描述"""

    dataset_path: str
    """数据集路径"""

    base_model: str
    """基础模型名称"""

    mode: TuningMode
    """微调模式"""

    priority: TuningPriority = TuningPriority.NORMAL
    """任务优先级"""

    status: TuningStatus = TuningStatus.IDLE
    """任务状态"""

    parameters: Dict[str, Any] = field(default_factory=dict)
    """微调参数"""

    created_at: float = field(default_factory=time.time)
    """创建时间"""

    started_at: Optional[float] = None
    """开始时间"""

    completed_at: Optional[float] = None
    """完成时间"""

    progress: float = 0.0
    """进度（0-1）"""

    result: Dict[str, Any] = field(default_factory=dict)
    """结果"""

    metrics: Optional[ModelMetrics] = None
    """性能指标"""

    logs: List[str] = field(default_factory=list)
    """日志"""

    retry_count: int = 0
    """重试次数"""

    max_retries: int = 2
    """最大重试次数"""

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            任务字典
        """
        data = asdict(self)
        # 特殊处理枚举类型
        data["mode"] = self.mode.value
        data["priority"] = self.priority.value
        data["status"] = self.status.value

        # 处理ModelMetrics
        if self.metrics:
            data["metrics"] = self.metrics.to_dict()

        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TuningTask":
        """
        从字典创建任务

        Args:
            data: 任务数据字典

        Returns:
            任务对象
        """
        # 复制字典，防止修改原始数据
        data_copy = data.copy()

        # 处理枚举类型
        if "mode" in data_copy:
            data_copy["mode"] = TuningMode(data_copy["mode"])

        if "priority" in data_copy:
            data_copy["priority"] = TuningPriority(data_copy["priority"])

        if "status" in data_copy:
            data_copy["status"] = TuningStatus(data_copy["status"])

        # 处理ModelMetrics
        if "metrics" in data_copy and data_copy["metrics"]:
            data_copy["metrics"] = ModelMetrics.from_dict(data_copy["metrics"])

        # 创建对象
        return cls(**data_copy)

    def add_log(self, message: str) -> None:
        """
        添加日志

        Args:
            message: 日志消息
        """
        timestamp = datetime.now().isoformat()
        self.logs.append(f"[{timestamp}] {message}")

    def update_progress(self, progress: float) -> None:
        """
        更新进度

        Args:
            progress: 进度值（0-1）
        """
        self.progress = max(0.0, min(1.0, progress))

    def can_retry(self) -> bool:
        """
        检查是否可以重试

        Returns:
            是否可以重试
        """
        return self.status == TuningStatus.FAILED and self.retry_count < self.max_retries

    def mark_started(self) -> None:
        """标记任务开始"""
        self.started_at = time.time()
        self.status = TuningStatus.RUNNING

    def mark_completed(self, success: bool = True) -> None:
        """
        标记任务完成

        Args:
            success: 是否成功
        """
        self.completed_at = time.time()
        self.progress = 1.0
        self.status = TuningStatus.SUCCEEDED if success else TuningStatus.FAILED

    def get_duration(self) -> Optional[float]:
        """
        获取任务持续时间

        Returns:
            持续时间（秒）
        """
        if self.started_at and self.completed_at:
            return self.completed_at - self.started_at
        if self.started_at:
            return time.time() - self.started_at
        return None


@dataclass
class PerformanceData:
    """模型性能数据"""

    model_id: str
    """模型ID"""

    timestamp: float
    """时间戳"""

    accuracy: float = 0.0
    """准确率"""

    latency: float = 0.0
    """延迟（秒）"""

    throughput: float = 0.0
    """吞吐量（请求/秒）"""

    error_rate: float = 0.0
    """错误率"""

    resource_usage: Dict[str, float] = field(default_factory=dict)
    """资源使用情况"""

    eval_metrics: Dict[str, float] = field(default_factory=dict)
    """评估指标"""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PerformanceData":
        """从字典创建"""
        return cls(**data)


class PerformanceTracker:
    """性能跟踪器，用于收集和分析模型性能数据"""

    def __init__(self, data_dir: str = None) -> None:
        """
        初始化性能跟踪器

        Args:
            data_dir: 数据目录
        """
        self.data_dir = data_dir or "data/performance"
        self.performance_file = os.path.join(self.data_dir, "performance_data.jsonl")

        # 确保目录存在
        os.makedirs(os.path.dirname(self.performance_file), exist_ok=True)

        # 内存缓存
        self._cache: Dict[str, List[PerformanceData]] = {}
        self._cache_lock = threading.Lock()

        # 加载数据
        self._load_data()

    def _load_data(self) -> None:
        """加载性能数据"""
        with self._cache_lock:
            self._cache = {}

            if os.path.exists(self.performance_file):
                try:
                    with open(self.performance_file, encoding="utf-8") as f:
                        for line in f:
                            try:
                                data = json.loads(line.strip())
                                perf_data = PerformanceData.from_dict(data)

                                # 添加到缓存
                                if perf_data.model_id not in self._cache:
                                    self._cache[perf_data.model_id] = []

                                self._cache[perf_data.model_id].append(perf_data)
                            except Exception as e:
                                logger.error(f"加载性能数据行失败: {e}")
                except Exception as e:
                    logger.error(f"加载性能数据文件失败: {e}")

    def add_data(self, data: PerformanceData) -> None:
        """
        添加性能数据

        Args:
            data: 性能数据
        """
        with self._cache_lock:
            # 添加到缓存
            if data.model_id not in self._cache:
                self._cache[data.model_id] = []

            self._cache[data.model_id].append(data)

            # 写入文件
            try:
                with open(self.performance_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(data.to_dict()) + "\n")
            except Exception as e:
                logger.error(f"保存性能数据失败: {e}")

    def get_model_data(self, model_id: str, limit: int = None) -> List[PerformanceData]:
        """
        获取模型性能数据

        Args:
            model_id: 模型ID
            limit: 限制数量

        Returns:
            性能数据列表
        """
        with self._cache_lock:
            if model_id not in self._cache:
                return []

            # 按时间戳排序
            data = sorted(self._cache[model_id], key=lambda x: x.timestamp, reverse=True)

            # 限制数量
            if limit is not None:
                data = data[:limit]

            return data

    def calculate_trend(self, model_id: str, metric: str, window: int = 10) -> Dict[str, float]:
        """
        计算性能趋势

        Args:
            model_id: 模型ID
            metric: 指标名称
            window: 窗口大小

        Returns:
            趋势分析结果
        """
        data = self.get_model_data(model_id, limit=window)

        if not data:
            return {"trend": 0, "current": 0, "average": 0}

        # 提取指标值
        values = []
        for item in data:
            # 检查基本指标
            if hasattr(item, metric):
                values.append(getattr(item, metric))
            # 检查评估指标
            elif metric in item.eval_metrics:
                values.append(item.eval_metrics[metric])
            # 检查资源使用指标
            elif metric in item.resource_usage:
                values.append(item.resource_usage[metric])

        if not values:
            return {"trend": 0, "current": 0, "average": 0}

        # 计算趋势
        if len(values) >= 2:
            first_half = values[len(values) // 2 :]
            second_half = values[: len(values) // 2]

            first_avg = sum(first_half) / len(first_half)
            second_avg = sum(second_half) / len(second_half)

            trend = ((second_avg - first_avg) / max(0.001, first_avg)) * 100
        else:
            trend = 0

        # 计算平均值和当前值
        average = sum(values) / len(values)
        current = values[0]

        return {"trend": round(trend, 2), "current": current, "average": average}


class TuningDecisionSystem:
    """智能微调决策系统，基于性能数据决定是否需要微调"""

    def __init__(
        self, performance_tracker: PerformanceTracker, config: Dict[str, Any] = None
    ) -> None:
        """
        初始化决策系统

        Args:
            performance_tracker: 性能跟踪器
            config: 决策配置
        """
        self.performance_tracker = performance_tracker
        self.config = config or {}

        # 默认配置
        self.default_config = {
            "accuracy_threshold": 0.75,  # 准确率阈值
            "error_rate_threshold": 0.05,  # 错误率阈值
            "latency_threshold": 2.0,  # 延迟阈值（秒）
            "performance_window": 20,  # 性能窗口大小
            "trend_threshold": -5.0,  # 趋势阈值（百分比）
            "min_samples": 10,  # 最小样本数
            "trigger_metrics": ["accuracy", "error_rate", "latency"],  # 触发指标
        }

        # 合并配置
        for key, value in self.default_config.items():
            if key not in self.config:
                self.config[key] = value

    def needs_tuning(self, model_id: str) -> Tuple[bool, Dict[str, Any]]:
        """
        判断模型是否需要微调

        Args:
            model_id: 模型ID

        Returns:
            (是否需要微调, 决策详情)
        """
        # 获取性能数据
        data = self.performance_tracker.get_model_data(
            model_id, limit=self.config["performance_window"]
        )

        # 数据不足
        if len(data) < self.config["min_samples"]:
            return False, {"reason": "insufficient_data", "samples": len(data)}

        # 分析指标
        triggers = []
        metrics = {}

        # 检查所有触发指标
        for metric in self.config["trigger_metrics"]:
            trend_data = self.performance_tracker.calculate_trend(
                model_id, metric, window=self.config["performance_window"]
            )

            metrics[metric] = trend_data

            # 检查是否触发微调
            if metric == "accuracy":
                # 准确率小于阈值或显著下降
                if (
                    trend_data["current"] < self.config["accuracy_threshold"]
                    or trend_data["trend"] < self.config["trend_threshold"]
                ):
                    triggers.append(f"{metric}_issue")

            elif metric == "error_rate":
                # 错误率大于阈值或显著上升
                if trend_data["current"] > self.config["error_rate_threshold"] or trend_data[
                    "trend"
                ] > abs(self.config["trend_threshold"]):
                    triggers.append(f"{metric}_issue")

            elif metric == "latency":
                # 延迟大于阈值或显著上升
                if trend_data["current"] > self.config["latency_threshold"] or trend_data[
                    "trend"
                ] > abs(self.config["trend_threshold"]):
                    triggers.append(f"{metric}_issue")

        # 决定是否需要微调
        needs_tuning = len(triggers) > 0

        # 返回结果
        return needs_tuning, {"triggers": triggers, "metrics": metrics, "samples": len(data)}


class TaskScheduler:
    """微调任务调度器，管理任务队列和执行"""

    def __init__(self, max_concurrent_tasks: int = 1) -> None:
        """
        初始化任务调度器

        Args:
            max_concurrent_tasks: 最大并发任务数
        """
        self.task_queue: List[TuningTask] = []
        self.active_tasks: Dict[str, TuningTask] = {}
        self.completed_tasks: Dict[str, TuningTask] = {}
        self.max_concurrent_tasks = max_concurrent_tasks

        # 锁，确保线程安全
        self._queue_lock = threading.Lock()

        # 任务处理回调
        self._task_handler: Optional[Callable[[TuningTask], None]] = None

        # 调度器线程
        self._scheduler_thread = None
        self._running = False

    def start(self) -> None:
        """启动调度器"""
        if self._scheduler_thread is not None and self._scheduler_thread.is_alive():
            return

        self._running = True
        self._scheduler_thread = threading.Thread(target=self._scheduler_loop, daemon=True)
        self._scheduler_thread.start()

    def stop(self) -> None:
        """停止调度器"""
        self._running = False
        if self._scheduler_thread is not None:
            self._scheduler_thread.join(timeout=5.0)

    def set_task_handler(self, handler: Callable[[TuningTask], None]) -> None:
        """
        设置任务处理回调

        Args:
            handler: 任务处理函数
        """
        self._task_handler = handler

    def schedule_task(self, task: TuningTask) -> bool:
        """
        调度任务

        Args:
            task: 微调任务

        Returns:
            是否成功调度
        """
        with self._queue_lock:
            # 检查是否已存在
            for existing_task in self.task_queue:
                if existing_task.task_id == task.task_id:
                    return False

            # 检查是否活跃
            if task.task_id in self.active_tasks:
                return False

            # 添加到队列
            self.task_queue.append(task)

            # 按优先级排序
            self.task_queue.sort(key=lambda t: t.priority.value, reverse=True)

            return True

    def cancel_task(self, task_id: str) -> bool:
        """
        取消任务

        Args:
            task_id: 任务ID

        Returns:
            是否成功取消
        """
        with self._queue_lock:
            # 检查队列
            for i, task in enumerate(self.task_queue):
                if task.task_id == task_id:
                    task.status = TuningStatus.CANCELED
                    self.completed_tasks[task_id] = task
                    del self.task_queue[i]
                    return True

            # 检查活跃任务
            if task_id in self.active_tasks:
                # 标记为取消，实际取消由任务处理器负责
                self.active_tasks[task_id].status = TuningStatus.CANCELED
                return True

            return False

    def get_task(self, task_id: str) -> Optional[TuningTask]:
        """
        获取任务

        Args:
            task_id: 任务ID

        Returns:
            任务对象
        """
        # 检查队列
        for task in self.task_queue:
            if task.task_id == task_id:
                return task

        # 检查活跃任务
        if task_id in self.active_tasks:
            return self.active_tasks[task_id]

        # 检查完成任务
        if task_id in self.completed_tasks:
            return self.completed_tasks[task_id]

        return None

    def list_tasks(
        self, status: Optional[TuningStatus] = None, limit: int = 100
    ) -> List[TuningTask]:
        """
        列出任务

        Args:
            status: 筛选状态
            limit: 限制数量

        Returns:
            任务列表
        """
        with self._queue_lock:
            # 合并所有任务
            all_tasks = (
                list(self.task_queue)
                + list(self.active_tasks.values())
                + list(self.completed_tasks.values())
            )

            # 按时间排序
            all_tasks.sort(key=lambda t: t.created_at, reverse=True)

            # 筛选状态
            if status is not None:
                all_tasks = [t for t in all_tasks if t.status == status]

            # 限制数量
            if limit > 0:
                all_tasks = all_tasks[:limit]

            return all_tasks

    def _scheduler_loop(self) -> None:
        """调度器循环"""
        while self._running:
            try:
                self._process_queue()
                # 小休眠，防止CPU占用过高
                time.sleep(1.0)
            except Exception as e:
                logger.error(f"调度器循环异常: {e}")
                time.sleep(5.0)  # 错误后稍长休眠

    def _process_queue(self) -> None:
        """处理任务队列"""
        if not self._task_handler:
            return

        with self._queue_lock:
            # 检查活跃任务数量
            if len(self.active_tasks) >= self.max_concurrent_tasks:
                return

            # 没有等待任务
            if not self.task_queue:
                return

            # 获取下一个任务
            task = self.task_queue.pop(0)

            # 添加到活跃任务
            self.active_tasks[task.task_id] = task

        # 提交任务处理
        try:
            # 使用新线程处理任务
            thread = threading.Thread(target=self._handle_task, args=(task,), daemon=True)
            thread.start()
        except Exception as e:
            logger.error(f"提交任务失败: {e}")
            with self._queue_lock:
                # 移回队列
                task.add_log(f"提交失败: {e}")
                self.task_queue.insert(0, task)
                if task.task_id in self.active_tasks:
                    del self.active_tasks[task.task_id]

    def _handle_task(self, task: TuningTask) -> None:
        """
        处理任务

        Args:
            task: 微调任务
        """
        try:
            # 调用处理回调
            if self._task_handler:
                self._task_handler(task)

        except Exception as e:
            logger.error(f"任务处理异常: {e}")
            task.add_log(f"处理异常: {e!s}")
            task.add_log(traceback.format_exc())
            task.status = TuningStatus.FAILED

        finally:
            with self._queue_lock:
                # 移出活跃任务
                if task.task_id in self.active_tasks:
                    del self.active_tasks[task.task_id]

                # 添加到完成任务
                self.completed_tasks[task.task_id] = task

                # 限制完成任务数量
                if len(self.completed_tasks) > 1000:
                    # 删除最早的任务
                    oldest_key = min(
                        self.completed_tasks.keys(),
                        key=lambda k: self.completed_tasks[k].created_at,
                    )
                    del self.completed_tasks[oldest_key]


class TuningManager:
    """
    模型微调管理系统，负责协调模型微调任务和管理模型生命周期
    """

    def __init__(self, data_dir: str = None, config: Dict[str, Any] = None) -> None:
        """
        初始化微调管理器

        Args:
            data_dir: 数据目录
            config: 配置
        """
        # 设置数据目录
        self.data_dir = data_dir or os.path.join(os.getenv("DATA_DIR", "data"), "tuning")

        # 创建目录
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(os.path.join(self.data_dir, "datasets"), exist_ok=True)
        os.makedirs(os.path.join(self.data_dir, "models"), exist_ok=True)
        os.makedirs(os.path.join(self.data_dir, "logs"), exist_ok=True)
        os.makedirs(os.path.join(self.data_dir, "evaluations"), exist_ok=True)

        # 配置
        self.config = config or {}

        # 默认配置
        self.default_config = {
            "base_model": "qwen2.5-coder",  # 基础模型
            "max_concurrent_tasks": 1,  # 最大并发任务
            "task_timeout_minutes": 120,  # 任务超时时间
            "evaluation_samples": 50,  # 评估样本数量
            "keep_models_count": 5,  # 保留模型数量
            "enable_auto_tuning": True,  # 启用自动微调
            "auto_tuning_interval_hours": 24,  # 自动微调间隔
            "model_cleanup_enabled": True,  # 启用模型清理
            "evaluation_enabled": True,  # 启用评估
            "ollama_path": "ollama",  # Ollama路径
            "ollama_base_url": "http://localhost:11434",  # Ollama基础URL
            "optimization_metrics": ["accuracy", "latency", "memory_usage"],  # 优化指标
        }

        # 合并配置
        for key, value in self.default_config.items():
            if key not in self.config:
                self.config[key] = value

        # 路径
        self.tasks_file = os.path.join(self.data_dir, "tasks.json")
        self.models_file = os.path.join(self.data_dir, "models.json")
        self.performance_dir = os.path.join(self.data_dir, "performance")

        # 初始化组件
        self.performance_tracker = PerformanceTracker(data_dir=self.performance_dir)

        self.decision_system = TuningDecisionSystem(
            performance_tracker=self.performance_tracker,
            config=self.config.get("decision_system", {}),
        )

        self.task_scheduler = TaskScheduler(
            max_concurrent_tasks=self.config["max_concurrent_tasks"]
        )

        # 指定任务处理回调
        self.task_scheduler.set_task_handler(self._process_tuning_task)

        # 启动调度器
        self.task_scheduler.start()

        # 模型优化器
        self.model_tuner = OptimizedModelTuner(
            base_model=self.config["base_model"],
            models_dir=os.path.join(self.data_dir, "models"),
            ollama_path=self.config["ollama_path"],
            max_kept_models=self.config["keep_models_count"],
            enable_incremental=True,
        )

        # 上次自动微调时间
        self.last_auto_tuning_time = time.time() - (
            self.config["auto_tuning_interval_hours"] * 3600 * 0.9  # 设为接近需要微调的时间
        )

        # 状态
        self.running = True

        # 自动微调线程
        self._auto_tuning_thread = None
        if self.config["enable_auto_tuning"]:
            self._start_auto_tuning_thread()

        logger.info(f"微调管理器初始化完成，数据目录: {self.data_dir}")

    def shutdown(self) -> None:
        """关闭微调管理器"""
        self.running = False
        self.task_scheduler.stop()

        if self._auto_tuning_thread is not None:
            self._auto_tuning_thread.join(timeout=5.0)

        logger.info("微调管理器已关闭")

    def create_task(
        self,
        name: str,
        description: str,
        dataset_path: str,
        mode: TuningMode = TuningMode.MANUAL,
        base_model: str = None,
        priority: TuningPriority = TuningPriority.NORMAL,
        parameters: Dict[str, Any] = None,
    ) -> str:
        """
        创建微调任务

        Args:
            name: 任务名称
            description: 任务描述
            dataset_path: 数据集路径
            mode: 微调模式
            base_model: 基础模型
            priority: 优先级
            parameters: 微调参数

        Returns:
            任务ID
        """
        # 验证数据集路径
        if not os.path.exists(dataset_path):
            raise ValueError(f"数据集路径不存在: {dataset_path}")

        # 创建任务ID
        task_id = f"tune_{int(time.time())}_{uuid.uuid4().hex[:8]}"

        # 使用默认基础模型
        if base_model is None:
            base_model = self.config["base_model"]

        # 默认参数
        default_params = {
            "validation_split": 0.2,
            "max_epochs": 3,
            "evaluation_enabled": self.config["evaluation_enabled"],
        }

        # 合并参数
        task_parameters = default_params.copy()
        if parameters:
            task_parameters.update(parameters)

        # 创建任务
        task = TuningTask(
            task_id=task_id,
            name=name,
            description=description,
            dataset_path=dataset_path,
            base_model=base_model,
            mode=mode,
            priority=priority,
            parameters=task_parameters,
        )

        # 调度任务
        self.task_scheduler.schedule_task(task)

        logger.info(f"创建微调任务: {task_id}, 名称: {name}, 模式: {mode.value}")
        return task_id

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        """
        获取任务详情

        Args:
            task_id: 任务ID

        Returns:
            任务详情
        """
        task = self.task_scheduler.get_task(task_id)
        if task:
            return task.to_dict()
        return None

    def list_tasks(self, status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """
        列出任务

        Args:
            status: 筛选状态
            limit: 限制数量

        Returns:
            任务列表
        """
        # 转换状态字符串为枚举
        status_enum = None
        if status:
            try:
                status_enum = TuningStatus(status)
            except ValueError:
                pass

        # 获取任务
        tasks = self.task_scheduler.list_tasks(status=status_enum, limit=limit)

        # 转换为字典
        return [task.to_dict() for task in tasks]

    def cancel_task(self, task_id: str) -> bool:
        """
        取消任务

        Args:
            task_id: 任务ID

        Returns:
            是否成功取消
        """
        return self.task_scheduler.cancel_task(task_id)

    def get_model_info(self, model_name: str) -> Dict[str, Any]:
        """
        获取模型信息

        Args:
            model_name: 模型名称

        Returns:
            模型信息
        """
        # 使用优化器获取模型信息
        model_info = self.model_tuner.get_model_info(model_name)

        # 获取性能数据
        perf_data = self.performance_tracker.get_model_data(model_name, limit=10)
        performance = [data.to_dict() for data in perf_data]

        # 添加性能数据
        model_info["performance"] = performance

        return model_info

    def list_models(self) -> List[Dict[str, Any]]:
        """
        列出模型

        Returns:
            模型列表
        """
        # 使用优化器列出模型
        models = self.model_tuner.list_models()

        # 添加性能数据
        for model in models:
            name = model["name"]
            perf_data = self.performance_tracker.get_model_data(name, limit=1)

            if perf_data:
                model["latest_performance"] = perf_data[0].to_dict()

        return models

    def get_best_model(self) -> Optional[str]:
        """
        获取最佳模型

        Returns:
            最佳模型名称
        """
        return self.model_tuner.get_best_model()

    def add_performance_data(self, model_id: str, metrics: Dict[str, Any]) -> bool:
        """
        添加性能数据

        Args:
            model_id: 模型ID
            metrics: 性能指标

        Returns:
            是否成功
        """
        # 创建性能数据
        perf_data = PerformanceData(model_id=model_id, timestamp=time.time())

        # 设置基本指标
        if "accuracy" in metrics:
            perf_data.accuracy = float(metrics["accuracy"])

        if "latency" in metrics:
            perf_data.latency = float(metrics["latency"])

        if "throughput" in metrics:
            perf_data.throughput = float(metrics["throughput"])

        if "error_rate" in metrics:
            perf_data.error_rate = float(metrics["error_rate"])

        # 设置资源使用
        if "resource_usage" in metrics and isinstance(metrics["resource_usage"], dict):
            perf_data.resource_usage = metrics["resource_usage"]

        # 设置评估指标
        if "eval_metrics" in metrics and isinstance(metrics["eval_metrics"], dict):
            perf_data.eval_metrics = metrics["eval_metrics"]

        # 添加数据
        self.performance_tracker.add_data(perf_data)

        # 检查是否需要触发自动微调
        if self.config["enable_auto_tuning"]:
            self._check_auto_tuning(model_id)

        return True

    def run_evaluation(self, model_name: str, dataset_path: Optional[str] = None) -> Dict[str, Any]:
        """
        运行模型评估

        Args:
            model_name: 模型名称
            dataset_path: 数据集路径

        Returns:
            评估结果
        """
        # 默认使用验证数据集
        if not dataset_path:
            # 生成验证数据集
            try:
                # 查找验证数据集
                validation_dir = os.path.join(self.model_tuner.validation_dir)
                validation_files = [
                    os.path.join(validation_dir, f)
                    for f in os.listdir(validation_dir)
                    if f.startswith("valid_") and f.endswith(".jsonl")
                ]

                if validation_files:
                    # 使用最新的验证数据集
                    validation_files.sort(key=os.path.getmtime, reverse=True)
                    dataset_path = validation_files[0]
                    logger.info(f"使用验证数据集: {dataset_path}")
                else:
                    logger.warning("未找到验证数据集")
                    return {"error": "未找到验证数据集"}

            except Exception as e:
                logger.error(f"查找验证数据集失败: {e}")
                return {"error": f"查找验证数据集失败: {e!s}"}

        # 运行评估
        try:
            # 获取模型指标
            metrics = self.model_tuner.evaluate_model(model_name, dataset_path)

            # 转换为字典
            result = metrics.to_dict()

            # 添加性能数据
            self.add_performance_data(
                model_id=model_name,
                metrics={
                    "accuracy": metrics.accuracy,
                    "latency": metrics.response_time,
                    "error_rate": max(0.0, 1.0 - metrics.accuracy),
                    "eval_metrics": {
                        "f1_score": metrics.f1_score,
                        "precision": metrics.precision,
                        "recall": metrics.recall,
                        "vulnerability_detection_rate": metrics.vulnerability_detection_rate,
                    },
                    "resource_usage": {"memory_usage": metrics.memory_usage},
                },
            )

            return {
                "success": True,
                "model_name": model_name,
                "metrics": result,
                "dataset": dataset_path,
            }

        except Exception as e:
            logger.error(f"评估模型失败: {e}")
            return {"error": f"评估模型失败: {e!s}"}

    def needs_tuning(self, model_name: str) -> Dict[str, Any]:
        """
        检查模型是否需要微调

        Args:
            model_name: 模型名称

        Returns:
            决策结果
        """
        needs_tuning, details = self.decision_system.needs_tuning(model_name)

        return {"needs_tuning": needs_tuning, "model_name": model_name, "details": details}

    def _process_tuning_task(self, task: TuningTask) -> None:
        """
        处理微调任务

        Args:
            task: 微调任务
        """
        logger.info(f"开始处理微调任务: {task.task_id}, 名称: {task.name}")

        try:
            # 标记任务开始
            task.mark_started()
            task.add_log(f"开始处理任务: {task.name}")
            task.add_log(f"数据集: {task.dataset_path}")
            task.add_log(f"基础模型: {task.base_model}")

            # 更新进度
            task.update_progress(0.1)

            # 运行微调
            task.add_log("开始微调模型...")
            tuning_result = self.model_tuner.tune_model(
                dataset_path=task.dataset_path,
                validation_split=task.parameters.get("validation_split", 0.2),
            )

            # 检查结果
            if not tuning_result.get("success", False):
                error_msg = tuning_result.get("error", "未知错误")
                task.add_log(f"微调失败: {error_msg}")
                task.status = TuningStatus.FAILED
                task.result = tuning_result
                return

            # 记录结果
            task.add_log(f"微调成功! 新模型: {tuning_result['model_name']}")
            task.update_progress(0.7)

            # 运行评估
            if task.parameters.get("evaluation_enabled", True):
                task.add_log("开始评估模型...")
                task.status = TuningStatus.EVALUATING

                evaluation_result = self.run_evaluation(model_name=tuning_result["model_name"])

                if "error" in evaluation_result:
                    task.add_log(f"评估警告: {evaluation_result['error']}")
                else:
                    task.add_log("评估完成!")
                    task.add_log(f"准确率: {evaluation_result['metrics']['accuracy']:.2f}")
                    task.add_log(f"F1分数: {evaluation_result['metrics']['f1_score']:.2f}")

                # 添加评估结果
                tuning_result["evaluation"] = evaluation_result

            # 更新任务结果
            task.result = tuning_result
            task.metrics = ModelMetrics.from_dict(tuning_result["metrics"])

            # 标记任务完成
            task.update_progress(1.0)
            task.mark_completed(success=True)
            task.add_log("任务成功完成!")

            logger.info(f"微调任务完成: {task.task_id}, 模型: {tuning_result['model_name']}")

        except Exception as e:
            task.status = TuningStatus.FAILED
            task.add_log(f"任务异常: {e!s}")
            task.add_log(traceback.format_exc())
            logger.error(f"处理微调任务异常: {e}")

    def _check_auto_tuning(self, model_name: str = None) -> bool:
        """
        检查是否需要自动微调

        Args:
            model_name: 模型名称

        Returns:
            是否需要微调
        """
        # 检查是否启用自动微调
        if not self.config["enable_auto_tuning"]:
            return False

        # 检查时间间隔
        current_time = time.time()
        time_since_last = current_time - self.last_auto_tuning_time
        interval_seconds = self.config["auto_tuning_interval_hours"] * 3600

        if time_since_last < interval_seconds:
            return False

        # 确定模型名称
        if model_name is None:
            model_name = self.get_best_model()
            if not model_name:
                model_name = self.config["base_model"]

        # 检查是否需要微调
        needs_tuning, details = self.decision_system.needs_tuning(model_name)

        if needs_tuning:
            # 创建微调任务
            logger.info(f"触发自动微调, 模型: {model_name}, 原因: {details['triggers']}")

            # 查找数据集
            dataset_path = None
            try:
                # 查找验证数据集
                validation_dir = os.path.join(self.model_tuner.validation_dir)
                validation_files = [
                    os.path.join(validation_dir, f)
                    for f in os.listdir(validation_dir)
                    if f.startswith("valid_") and f.endswith(".jsonl")
                ]

                if validation_files:
                    # 使用最新的验证数据集
                    validation_files.sort(key=os.path.getmtime, reverse=True)
                    dataset_path = validation_files[0]
                    logger.info(f"使用验证数据集: {dataset_path}")
            except Exception as e:
                logger.error(f"查找验证数据集失败: {e}")

            # 如果找不到数据集，使用样本目录
            if not dataset_path:
                sample_dir = os.path.join(self.data_dir, "datasets")
                sample_files = [
                    os.path.join(sample_dir, f)
                    for f in os.listdir(sample_dir)
                    if f.endswith(".jsonl")
                ]

                if sample_files:
                    # 使用最新的样本数据集
                    sample_files.sort(key=os.path.getmtime, reverse=True)
                    dataset_path = sample_files[0]
                    logger.info(f"使用样本数据集: {dataset_path}")

            if dataset_path:
                # 创建自动微调任务
                self.create_task(
                    name=f"自动微调 {datetime.now().strftime('%Y-%m-%d %H:%M')}",
                    description=f"基于性能分析的自动微调, 触发指标: {', '.join(details['triggers'])}",
                    dataset_path=dataset_path,
                    mode=TuningMode.AUTO,
                    base_model=model_name,
                    priority=TuningPriority.NORMAL,
                )

                # 更新上次微调时间
                self.last_auto_tuning_time = current_time
                return True
            logger.warning("自动微调失败：未找到有效数据集")

        return False

    def _start_auto_tuning_thread(self) -> None:
        """启动自动微调线程"""

        def auto_tuning_loop() -> None:
            while self.running:
                try:
                    # 检查是否需要自动微调
                    self._check_auto_tuning()

                    # 等待一段时间
                    time.sleep(60 * 30)  # 30分钟检查一次

                except Exception as e:
                    logger.error(f"自动微调线程异常: {e}")
                    time.sleep(60 * 60)  # 出错后等待1小时

        # 创建线程
        self._auto_tuning_thread = threading.Thread(target=auto_tuning_loop, daemon=True)
        self._auto_tuning_thread.start()
        logger.info("自动微调线程已启动")
