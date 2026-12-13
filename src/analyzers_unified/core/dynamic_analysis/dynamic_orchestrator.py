"""
动态分析编排器
=============

协调和管理整个动态分析流程，集成所有组件。

主要功能:
- 分析任务调度和管理
- 多设备并发分析
- 分析流程编排
- 结果聚合和报告
- 错误处理和恢复
"""

import asyncio
import json
import logging
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .apk_installer import APKInstaller
from .automated_interactor import AutomatedInteractor
from .avd_frida_integration import AVDFridaIntegration, DynamicAnalysisConfig
from .avd_manager import AVDConfig, AVDManager
from .enhanced_filesystem_monitor import EnhancedFilesystemMonitor
from .enhanced_memory_monitor import EnhancedMemoryMonitor
from .enhanced_network_monitor import EnhancedNetworkMonitor


logger = logging.getLogger(__name__)


class TaskStatus(Enum):
    """任务状态"""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class AnalysisTask:
    """分析任务"""

    id: str
    apk_path: str
    config: DynamicAnalysisConfig
    status: TaskStatus = TaskStatus.PENDING
    priority: int = 5  # 1-10, 10最高
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    device_id: Optional[str] = None

    @property
    def duration(self) -> Optional[float]:
        """获取任务执行时长"""
        if self.started_at and self.completed_at:
            return self.completed_at - self.started_at
        return None

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "apk_path": self.apk_path,
            "status": self.status.value,
            "priority": self.priority,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration": self.duration,
            "error": self.error,
            "device_id": self.device_id,
        }


class DynamicAnalysisOrchestrator:
    """动态分析编排器"""

    def __init__(
        self,
        sdk_path: Optional[str] = None,
        max_concurrent_analyses: int = 3,
        result_dir: str = "analysis_results",
    ):
        """
        初始化编排器

        Args:
            sdk_path: Android SDK路径
            max_concurrent_analyses: 最大并发分析数
            result_dir: 结果存储目录
        """
        self.sdk_path = sdk_path
        self.max_concurrent = max_concurrent_analyses
        self.result_dir = Path(result_dir)
        self.result_dir.mkdir(exist_ok=True)

        # 任务管理
        self.tasks: Dict[str, AnalysisTask] = {}
        self.task_queue: asyncio.Queue = asyncio.Queue()
        self.running_tasks: Set[str] = set()

        # 设备池
        self.device_pool: List[AVDFridaIntegration] = []
        self.available_devices: asyncio.Queue = asyncio.Queue()

        # 执行器
        self.executor = ThreadPoolExecutor(max_workers=max_concurrent_analyses)

        # 运行状态
        self.is_running = False
        self.workers = []

    async def initialize(self) -> None:
        """初始化编排器"""
        logger.info("Initializing Dynamic Analysis Orchestrator")

        # 创建设备池
        for i in range(self.max_concurrent):
            device_name = f"analysis_device_{i}"
            integration = AVDFridaIntegration(self.sdk_path)

            # 确保AVD存在
            avd_config = AVDConfig(
                name=device_name, api_level=30, ram_size=4096, heap_size=1024, headless=True
            )

            if not await integration.avd_manager.avd_exists(device_name):
                logger.info(f"Creating AVD {device_name}")
                await integration.avd_manager.create_avd(avd_config)

            self.device_pool.append(integration)
            await self.available_devices.put(integration)

        logger.info(f"Initialized {len(self.device_pool)} analysis devices")

    async def start(self) -> None:
        """启动编排器"""
        if self.is_running:
            logger.warning("Orchestrator is already running")
            return

        logger.info("Starting Dynamic Analysis Orchestrator")
        self.is_running = True

        # 启动工作线程
        for i in range(self.max_concurrent):
            worker = asyncio.create_task(self._worker(f"worker_{i}"))
            self.workers.append(worker)

        logger.info(f"Started {len(self.workers)} workers")

    async def stop(self) -> None:
        """停止编排器"""
        logger.info("Stopping Dynamic Analysis Orchestrator")
        self.is_running = False

        # 取消所有工作线程
        for worker in self.workers:
            worker.cancel()

        # 等待工作线程结束
        await asyncio.gather(*self.workers, return_exceptions=True)

        # 清理设备
        for device in self.device_pool:
            await device.avd_manager.cleanup_all()

        # 关闭执行器
        self.executor.shutdown(wait=True)

        logger.info("Orchestrator stopped")

    async def submit_analysis(
        self, apk_path: str, config: Optional[DynamicAnalysisConfig] = None, priority: int = 5
    ) -> str:
        """
        提交分析任务

        Args:
            apk_path: APK文件路径
            config: 分析配置
            priority: 优先级(1-10)

        Returns:
            任务ID
        """
        if not os.path.exists(apk_path):
            raise ValueError(f"APK file not found: {apk_path}")

        # 创建任务
        task_id = str(uuid.uuid4())
        task = AnalysisTask(
            id=task_id,
            apk_path=apk_path,
            config=config or DynamicAnalysisConfig(),
            priority=priority,
        )

        # 添加到任务列表
        self.tasks[task_id] = task
        task.status = TaskStatus.QUEUED

        # 加入队列
        await self.task_queue.put(task)

        logger.info(f"Submitted analysis task {task_id} for {apk_path}")
        return task_id

    async def batch_submit(
        self, apk_paths: List[str], config: Optional[DynamicAnalysisConfig] = None
    ) -> List[str]:
        """批量提交分析任务"""
        task_ids = []

        for apk_path in apk_paths:
            try:
                task_id = await self.submit_analysis(apk_path, config)
                task_ids.append(task_id)
            except Exception as e:
                logger.error(f"Failed to submit {apk_path}: {e}")

        return task_ids

    async def _worker(self, worker_name: str) -> None:
        """工作线程"""
        logger.info(f"{worker_name} started")

        while self.is_running:
            try:
                # 获取任务（带超时）
                task = await asyncio.wait_for(self.task_queue.get(), timeout=1.0)

                # 获取可用设备
                device = await self.available_devices.get()

                try:
                    # 执行分析
                    await self._execute_analysis(task, device)

                finally:
                    # 归还设备
                    await self.available_devices.put(device)

            except TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"{worker_name} error: {e}")

        logger.info(f"{worker_name} stopped")

    async def _execute_analysis(self, task: AnalysisTask, device: AVDFridaIntegration) -> None:
        """执行分析任务"""
        logger.info(f"Executing analysis task {task.id}")

        task.status = TaskStatus.RUNNING
        task.started_at = time.time()
        task.device_id = device.avd_manager.avd_home
        self.running_tasks.add(task.id)

        try:
            # 执行动态分析
            result = await device.analyze_apk_dynamically(task.apk_path, task.config)

            # 保存结果
            await self._save_results(task, result)

            # 更新任务状态
            task.status = TaskStatus.COMPLETED
            task.result = result
            task.completed_at = time.time()

            logger.info(f"Analysis task {task.id} completed successfully")

        except Exception as e:
            logger.error(f"Analysis task {task.id} failed: {e}")
            task.status = TaskStatus.FAILED
            task.error = str(e)
            task.completed_at = time.time()

        finally:
            self.running_tasks.discard(task.id)

    async def _save_results(self, task: AnalysisTask, result: Dict[str, Any]) -> None:
        """保存分析结果"""
        # 创建任务目录
        task_dir = self.result_dir / task.id
        task_dir.mkdir(exist_ok=True)

        # 保存基本信息
        info_file = task_dir / "analysis_info.json"
        with open(info_file, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "task": task.to_dict(),
                    "apk_info": {
                        "path": task.apk_path,
                        "name": os.path.basename(task.apk_path),
                        "size": os.path.getsize(task.apk_path),
                    },
                    "analysis_time": datetime.now().isoformat(),
                },
                f,
                indent=2,
            )

        # 保存完整结果
        result_file = task_dir / "analysis_result.json"
        with open(result_file, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

        # 生成报告
        report = await self._generate_report(task, result)
        report_file = task_dir / "analysis_report.md"
        with open(report_file, "w", encoding="utf-8") as f:
            f.write(report)

        logger.info(f"Results saved to {task_dir}")

    async def _generate_report(self, task: AnalysisTask, result: Dict[str, Any]) -> str:
        """生成分析报告"""
        summary = result.get("summary", {})
        behavior = result.get("behavior_analysis", {})
        ai_analysis = result.get("ai_analysis", {})

        # 反欺骗: AI 分析 unavailable 时诚实渲染, 不把 None/伪造值格式化为百分比
        if ai_analysis.get("backend_status") == "unavailable":
            ai_section = (
                "- **状态**: 未执行真实 AI 分析 (unavailable)\n"
                f"- **说明**: {ai_analysis.get('note', 'AI enhancement not wired')}"
            )
        else:
            # 反欺骗: malicious_probability/confidence 可能为 None (LLM 定性评级非校准数值) →
            # 显示 N/A 而非伪造 0.00%; 行为分类是真实 LLM 定性结论
            _mp = ai_analysis.get("malicious_probability")
            _conf = (ai_analysis.get("ai_consensus") or {}).get("confidence")
            mp_text = f"{_mp:.2%}" if isinstance(_mp, (int, float)) else "N/A (定性评估)"
            conf_text = f"{_conf:.2%}" if isinstance(_conf, (int, float)) else "N/A"
            ai_section = (
                f"- **恶意可能性**: {mp_text}\n"
                f"- **行为分类**: {ai_analysis.get('behavior_classification') or 'unknown'}\n"
                f"- **AI共识度**: {conf_text}"
            )

        report = f"""# 动态分析报告

## 基本信息
- **任务ID**: {task.id}
- **APK文件**: {os.path.basename(task.apk_path)}
- **分析时间**: {datetime.fromtimestamp(task.started_at).strftime("%Y-%m-%d %H:%M:%S")}
- **执行时长**: {task.duration:.2f}秒

## 分析概要
- **包名**: {summary.get("package_name", "N/A")}
- **API调用数**: {summary.get("total_api_calls", 0)}
- **网络请求数**: {summary.get("total_network_requests", 0)}
- **风险评分**: {summary.get("risk_score", 0):.2f}

## 行为分析
- **恶意概率**: {behavior.get("malicious_probability", 0):.2%}
- **可疑行为**: {len(behavior.get("suspicious_behaviors", []))}项
- **敏感操作**: {len(behavior.get("sensitive_operations", []))}项

## AI分析结果
{ai_section}

## 安全建议
"""

        recommendations = ai_analysis.get("security_recommendations", [])
        for i, rec in enumerate(recommendations, 1):
            report += f"{i}. {rec}\n"

        return report

    def get_task_status(self, task_id: str) -> Optional[Dict[str, Any]]:
        """获取任务状态"""
        if task_id not in self.tasks:
            return None

        task = self.tasks[task_id]
        return task.to_dict()

    def get_all_tasks(self) -> List[Dict[str, Any]]:
        """获取所有任务"""
        return [task.to_dict() for task in self.tasks.values()]

    def get_running_tasks(self) -> List[Dict[str, Any]]:
        """获取运行中的任务"""
        return [task.to_dict() for task in self.tasks.values() if task.status == TaskStatus.RUNNING]

    async def cancel_task(self, task_id: str) -> bool:
        """取消任务"""
        if task_id not in self.tasks:
            return False

        task = self.tasks[task_id]

        if task.status in [TaskStatus.PENDING, TaskStatus.QUEUED]:
            task.status = TaskStatus.CANCELLED
            task.completed_at = time.time()
            return True

        # 运行中的任务暂不支持取消
        return False

    async def get_analysis_result(self, task_id: str) -> Optional[Dict[str, Any]]:
        """获取分析结果"""
        if task_id not in self.tasks:
            return None

        task = self.tasks[task_id]

        if task.status != TaskStatus.COMPLETED:
            return None

        # 从文件加载结果
        result_file = self.result_dir / task_id / "analysis_result.json"

        if result_file.exists():
            with open(result_file, encoding="utf-8") as f:
                return json.load(f)

        return task.result

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        total_tasks = len(self.tasks)
        status_counts = {}

        for task in self.tasks.values():
            status = task.status.value
            status_counts[status] = status_counts.get(status, 0) + 1

        # 计算平均执行时间
        completed_tasks = [
            task
            for task in self.tasks.values()
            if task.status == TaskStatus.COMPLETED and task.duration
        ]

        avg_duration = 0
        if completed_tasks:
            avg_duration = sum(task.duration for task in completed_tasks) / len(completed_tasks)

        return {
            "total_tasks": total_tasks,
            "status_distribution": status_counts,
            "running_tasks": len(self.running_tasks),
            "queue_size": self.task_queue.qsize(),
            "average_duration": avg_duration,
            "success_rate": (
                status_counts.get("completed", 0) / total_tasks if total_tasks > 0 else 0
            ),
        }
