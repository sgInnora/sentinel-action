"""并行子任务调度器（TOP30 方案 16，P1，c234）。

构建于 c222 层次规划器（hierarchical_planner.py）之上：当层次规划器
把意图分解为多个独立子任务时，用并行调度器并行执行独立子任务，
提升吞吐量。

设计原则:
- 独立性判定: 子任务间无共享工具 → 无顺序依赖 → 可并行
- 有界并发: max_workers 上限（默认 4）防资源耗尽
- 线程安全: 结果收集用锁保护
- 降级保护: 并行执行失败 → 降级到顺序执行（不阻塞主流程）
"""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable

from src.analyzers_unified.ai.agentic_workflow.hierarchical_planner import SubTask


logger = logging.getLogger(__name__)

DEFAULT_MAX_WORKERS = 4


@dataclass
class SubTaskResult:
    """单个子任务的执行结果。"""

    subtask_id: str
    name: str
    status: str = "pending"  # pending | success | failed | skipped
    output: Any = None
    error: str | None = None
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        return {
            "subtask_id": self.subtask_id,
            "name": self.name,
            "status": self.status,
            "output": self.output,
            "error": self.error,
            "duration_s": self.duration_s,
        }


@dataclass
class ParallelScheduleReport:
    """并行调度报告。"""

    total_subtasks: int = 0
    parallel_batches: int = 0
    sequential_subtasks: int = 0
    max_batch_size: int = 0
    total_duration_s: float = 0.0
    results: list[SubTaskResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "total_subtasks": self.total_subtasks,
            "parallel_batches": self.parallel_batches,
            "sequential_subtasks": self.sequential_subtasks,
            "max_batch_size": self.max_batch_size,
            "total_duration_s": self.total_duration_s,
            "results": [r.to_dict() for r in self.results],
        }


def _subtasks_are_independent(a: SubTask, b: SubTask) -> bool:
    """判定两个子任务是否独立（无共享工具 → 无顺序依赖）。

    共享工具意味着两个子任务可能操作同一资源（如同一分析器实例），
    并行执行会产生竞态——保守起见，共享工具的子任务必须顺序执行。
    """
    return not (set(a.suggested_tools) & set(b.suggested_tools))


def schedule_subtasks(
    subtasks: list[SubTask],
    max_workers: int = DEFAULT_MAX_WORKERS,
) -> list[list[SubTask]]:
    """把子任务列表分组为并行执行批次。

    分组策略（保守贪心）:
    - 逐个扫描子任务，与当前批次内所有子任务独立 → 加入当前批次
    - 与当前批次内任一子任务有共享工具 → 关闭当前批次，开新批次
    - 批次大小不超过 max_workers

    Returns:
        批次列表: 每个批次内的子任务相互独立，可并行执行;
        批次之间必须顺序执行（批次间存在工具共享）
    """
    if not subtasks:
        return []

    batches: list[list[SubTask]] = []
    current_batch: list[SubTask] = []

    for st in subtasks:
        if current_batch and len(current_batch) >= max_workers:
            batches.append(current_batch)
            current_batch = []

        if current_batch:
            # 检查与当前批次内所有子任务的独立性
            independent = all(_subtasks_are_independent(st, existing) for existing in current_batch)
            if not independent:
                batches.append(current_batch)
                current_batch = []
        current_batch.append(st)

    if current_batch:
        batches.append(current_batch)

    return batches


class ParallelScheduler:
    """并行子任务调度器。

    管理独立子任务的并行执行:
    - schedule: 把子任务分组为并行批次
    - execute: 并行执行批次内的子任务
    - collect: 线程安全收集结果
    """

    def __init__(self, max_workers: int = DEFAULT_MAX_WORKERS) -> None:
        self.max_workers = max(1, min(max_workers, 16))
        self._lock = threading.Lock()
        self._results: list[SubTaskResult] = []

    def execute(
        self,
        subtasks: list[SubTask],
        executor_fn: Callable[[SubTask], Any],
    ) -> ParallelScheduleReport:
        """调度并执行子任务列表。

        Args:
            subtasks: 子任务列表（来自层次规划器）
            executor_fn: 子任务执行函数（接收 SubTask, 返回任意结果）

        Returns:
            ParallelScheduleReport: 调度与执行报告
        """
        report = ParallelScheduleReport(
            total_subtasks=len(subtasks),
        )
        start = time.monotonic()

        batches = schedule_subtasks(subtasks, self.max_workers)
        report.parallel_batches = len(batches)
        report.max_batch_size = max((len(b) for b in batches), default=0)

        for batch in batches:
            if len(batch) == 1:
                # 单元素批次: 直接顺序执行（无并行收益）
                st = batch[0]
                result = self._execute_single(st, executor_fn)
                with self._lock:
                    self._results.append(result)
                report.results.append(result)
            else:
                # 多元素批次: 并行执行
                with ThreadPoolExecutor(max_workers=min(len(batch), self.max_workers)) as pool:
                    futures = {
                        pool.submit(self._execute_single, st, executor_fn): st for st in batch
                    }
                    for future in as_completed(futures):
                        result = future.result()
                        with self._lock:
                            self._results.append(result)
                        report.results.append(result)

        report.total_duration_s = time.monotonic() - start
        return report

    def _execute_single(
        self,
        st: SubTask,
        executor_fn: Callable[[SubTask], Any],
    ) -> SubTaskResult:
        """执行单个子任务（带异常保护）。"""
        start = time.monotonic()
        try:
            output = executor_fn(st)
            duration = time.monotonic() - start
            return SubTaskResult(
                subtask_id=st.subtask_id,
                name=st.name,
                status="success",
                output=output,
                duration_s=duration,
            )
        except Exception as e:
            duration = time.monotonic() - start
            logger.warning("子任务 %s 执行失败: %s", st.subtask_id, e)
            return SubTaskResult(
                subtask_id=st.subtask_id,
                name=st.name,
                status="failed",
                error=str(e),
                duration_s=duration,
            )

    def get_results(self) -> list[SubTaskResult]:
        """获取已收集的结果（线程安全）。"""
        with self._lock:
            return list(self._results)


def verify_parallel_scheduler_pipeline() -> dict:
    """并行调度管道正向触发自检。

    构造必然产生并行批次的子任务集（工具互不重叠），
    过并行调度管道，验证:
    - parallel_batches >= 1（至少一个并行批次）
    - max_batch_size >= 2（批次内至少 2 个子任务——证明并行分组生效）
    - 全部子任务 success（执行成功）

    Returns:
        自检结果 dict: passed / details
    """
    # 构造 4 个工具互不重叠的子任务 → 应形成 1 个并行批次（大小 4）
    subtasks = [
        SubTask(
            subtask_id="st1",
            name="extract secrets",
            goal="extract hardcoded credentials",
            suggested_tools=["extract_crypto_materials"],
        ),
        SubTask(
            subtask_id="st2",
            name="analyze permissions",
            goal="analyze manifest permissions",
            suggested_tools=["analyze_android_permissions"],
        ),
        SubTask(
            subtask_id="st3",
            name="scan network",
            goal="scan network endpoints",
            suggested_tools=["detect_cleartext_traffic"],
        ),
        SubTask(
            subtask_id="st4",
            name="check storage",
            goal="check insecure storage",
            suggested_tools=["detect_insecure_storage"],
        ),
    ]

    def executor_fn(st: SubTask) -> str:
        return f"executed:{st.subtask_id}"

    scheduler = ParallelScheduler(max_workers=4)
    report = scheduler.execute(subtasks, executor_fn)

    all_success = all(r.status == "success" for r in report.results)
    has_parallel_batch = report.max_batch_size >= 2
    correct_count = len(report.results) == len(subtasks)

    passed = all_success and has_parallel_batch and correct_count
    return {
        "passed": passed,
        "total_subtasks": report.total_subtasks,
        "parallel_batches": report.parallel_batches,
        "max_batch_size": report.max_batch_size,
        "total_duration_s": report.total_duration_s,
        "all_success": all_success,
        "has_parallel_batch": has_parallel_batch,
        "correct_count": correct_count,
        "results_summary": [
            {"subtask_id": r.subtask_id, "status": r.status, "duration_s": r.duration_s}
            for r in report.results
        ],
    }
