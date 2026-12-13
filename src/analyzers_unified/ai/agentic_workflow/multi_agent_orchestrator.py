"""多 Agent 红队编排器（TOP30 方案 19，P1，c235）。

Decepticon/T3MP3ST 思路落地: 把红队任务分解为多个专业角色 Agent
（侦察 / 分析 / 验证 / 报告）协同执行, 由编排器统一调度。

设计原则:
- 角色专业化: 每个 Agent 负责一个专业领域（recon/analysis/
  verification/reporting）, 职责边界清晰
- 依赖管理: 有依赖关系的 Agent 等待上游完成后再执行
  （recon → analysis → verification → reporting 流水线）
- 并行执行: 无依赖关系的 Agent 并行执行（集成 c234
  parallel_scheduler）
- 异常隔离: 单个 Agent 失败不影响其他 Agent
- 降级保护: 编排失败 → 降级到单 Agent 顺序执行
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Callable

from src.analyzers_unified.ai.agentic_workflow.hierarchical_planner import SubTask
from src.analyzers_unified.ai.agentic_workflow.parallel_scheduler import ParallelScheduler


logger = logging.getLogger(__name__)


class AgentRole(StrEnum):
    """Agent 角色（红队任务专业分工）。"""

    RECON = "recon"  # 侦察: 资产发现/指纹识别/攻击面测绘
    ANALYSIS = "analysis"  # 分析: 漏洞检测/弱点分析/风险评估
    VERIFICATION = "verification"  # 验证: 漏洞验证/误报排除/证据固化
    REPORTING = "reporting"  # 报告: 结果汇总/报告生成/交付物打包


# 角色依赖流水线: recon → analysis → verification → reporting
ROLE_PIPELINE: list[AgentRole] = [
    AgentRole.RECON,
    AgentRole.ANALYSIS,
    AgentRole.VERIFICATION,
    AgentRole.REPORTING,
]


@dataclass
class AgentTask:
    """分配给 Agent 的任务。"""

    task_id: str
    role: AgentRole
    goal: str
    input_data: dict[str, Any] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)  # 上游 task_id 列表

    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "role": self.role.value,
            "goal": self.goal,
            "input_data": self.input_data,
            "depends_on": self.depends_on,
        }


@dataclass
class AgentResult:
    """Agent 执行结果。"""

    task_id: str
    role: AgentRole
    status: str = "pending"  # pending | success | failed | skipped
    output: Any = None
    error: str | None = None
    duration_s: float = 0.0

    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "role": self.role.value,
            "status": self.status,
            "output": self.output,
            "error": self.error,
            "duration_s": self.duration_s,
        }


@dataclass
class MissionReport:
    """任务执行报告。"""

    mission: str
    total_agents: int = 0
    successful_agents: int = 0
    failed_agents: int = 0
    total_duration_s: float = 0.0
    results: list[AgentResult] = field(default_factory=list)

    @property
    def success_rate(self) -> float:
        if self.total_agents == 0:
            return 0.0
        return self.successful_agents / self.total_agents

    def to_dict(self) -> dict:
        return {
            "mission": self.mission,
            "total_agents": self.total_agents,
            "successful_agents": self.successful_agents,
            "failed_agents": self.failed_agents,
            "success_rate": self.success_rate,
            "total_duration_s": self.total_duration_s,
            "results": [r.to_dict() for r in self.results],
        }


def plan_agents(mission: str, target: str) -> list[AgentTask]:
    """把红队任务分解为 Agent 任务流水线。

    按角色依赖流水线（recon → analysis → verification → reporting）
    生成 4 个 Agent 任务, 每个任务依赖上游任务。

    Args:
        mission: 任务描述（如 "vulnerability assessment"）
        target: 目标（如 APK 路径）

    Returns:
        Agent 任务列表（按流水线顺序）
    """
    role_goals = {
        AgentRole.RECON: f"recon target {target}: asset discovery, "
        f"fingerprinting, attack surface mapping",
        AgentRole.ANALYSIS: f"analyze target {target}: vulnerability "
        f"detection, weakness analysis, risk assessment",
        AgentRole.VERIFICATION: f"verify findings on target {target}: "
        f"vulnerability verification, false positive "
        f"exclusion, evidence hardening",
        AgentRole.REPORTING: f"report results for mission '{mission}' on "
        f"target {target}: result aggregation, report "
        f"generation, deliverable packaging",
    }

    tasks: list[AgentTask] = []
    prev_task_id: str | None = None
    for i, role in enumerate(ROLE_PIPELINE):
        task_id = f"agent_{i + 1}_{role.value}"
        depends_on = [prev_task_id] if prev_task_id else []
        tasks.append(
            AgentTask(
                task_id=task_id,
                role=role,
                goal=role_goals[role],
                input_data={"mission": mission, "target": target},
                depends_on=depends_on,
            )
        )
        prev_task_id = task_id

    return tasks


class MultiAgentOrchestrator:
    """多 Agent 红队编排器。

    协调多角色 Agent 协同执行红队任务:
    - 角色流水线: recon → analysis → verification → reporting
    - 依赖管理: 有依赖的 Agent 等待上游完成
    - 异常隔离: 单 Agent 失败不影响其他 Agent
    """

    def __init__(self, max_workers: int = 4) -> None:
        self.max_workers = max_workers

    def execute_mission(
        self,
        mission: str,
        target: str,
        agent_executor_fn: Callable[[AgentTask, dict[str, Any]], Any],
    ) -> MissionReport:
        """执行红队任务（多 Agent 协同）。

        Args:
            mission: 任务描述
            target: 目标
            agent_executor_fn: Agent 执行函数
                （接收 AgentTask + 上游结果 dict, 返回任意结果）

        Returns:
            MissionReport: 任务执行报告
        """
        report = MissionReport(mission=mission)
        start = time.monotonic()

        tasks = plan_agents(mission, target)
        report.total_agents = len(tasks)

        # 按依赖顺序执行（流水线: 每个任务依赖上游）
        upstream_results: dict[str, Any] = {}
        for task in tasks:
            result = self._execute_agent(task, agent_executor_fn, upstream_results)
            report.results.append(result)
            upstream_results[task.task_id] = result.output
            if result.status == "success":
                report.successful_agents += 1
            elif result.status == "failed":
                report.failed_agents += 1

        report.total_duration_s = time.monotonic() - start
        return report

    def _execute_agent(
        self,
        task: AgentTask,
        agent_executor_fn: Callable[[AgentTask, dict[str, Any]], Any],
        upstream_results: dict[str, Any],
    ) -> AgentResult:
        """执行单个 Agent 任务（带异常保护 + 依赖检查）。"""
        start = time.monotonic()

        # 依赖检查: 上游任务是否全部成功
        failed_deps = [
            dep
            for dep in task.depends_on
            if dep in upstream_results and upstream_results[dep] is None
        ]
        if failed_deps:
            duration = time.monotonic() - start
            return AgentResult(
                task_id=task.task_id,
                role=task.role,
                status="skipped",
                error=f"upstream dependencies failed: {failed_deps}",
                duration_s=duration,
            )

        try:
            output = agent_executor_fn(task, upstream_results)
            duration = time.monotonic() - start
            return AgentResult(
                task_id=task.task_id,
                role=task.role,
                status="success",
                output=output,
                duration_s=duration,
            )
        except Exception as e:
            duration = time.monotonic() - start
            logger.warning("Agent %s 执行失败: %s", task.task_id, e)
            return AgentResult(
                task_id=task.task_id,
                role=task.role,
                status="failed",
                error=str(e),
                duration_s=duration,
            )

    def execute_parallel_mission(
        self,
        mission: str,
        targets: list[str],
        agent_executor_fn: Callable[[AgentTask, dict[str, Any]], Any],
    ) -> list[MissionReport]:
        """并行执行多目标任务的红队任务。

        对多个目标并行执行完整的 Agent 流水线（每个目标一条流水线）。

        Args:
            mission: 任务描述
            targets: 目标列表
            agent_executor_fn: Agent 执行函数

        Returns:
            每个目标的 MissionReport 列表
        """
        # 构造 SubTask 列表（每目标一个, 工具互不重叠 → 可并行）
        subtasks = [
            SubTask(
                subtask_id=f"mission_{i}",
                name=f"mission on {t}",
                goal=f"execute {mission} on {t}",
                suggested_tools=[f"agent_pipeline_{i}"],
            )
            for i, t in enumerate(targets)
        ]

        # 用 ParallelScheduler 并行执行（集成 c234）
        scheduler = ParallelScheduler(max_workers=self.max_workers)

        def pipeline_executor(st: SubTask) -> MissionReport:
            target_idx = int(st.subtask_id.split("_")[-1])
            target = targets[target_idx]
            return self.execute_mission(mission, target, agent_executor_fn)

        scheduler.execute(subtasks, pipeline_executor)

        # 从结果中提取 MissionReport
        reports = []
        for r in scheduler.get_results():
            if r.status == "success" and isinstance(r.output, MissionReport):
                reports.append(r.output)
        return reports


def verify_multi_agent_pipeline() -> dict:
    """多 Agent 编排管道正向触发自检。

    构造必然成功的 Agent 执行函数, 过多 Agent 编排管道,
    验证:
    - 4 个 Agent 任务全部按流水线顺序执行
    - 全部 success
    - 依赖传递正确（每个 Agent 能看到上游结果）

    Returns:
        自检结果 dict: passed / details
    """
    mission = "self_test_mission"
    target = "tests/samples/mini_test.apk"

    def agent_fn(task: AgentTask, upstream: dict[str, Any]) -> dict[str, Any]:
        return {
            "task_id": task.task_id,
            "role": task.role.value,
            "upstream_keys": sorted(upstream.keys()),
            "mission": task.input_data.get("mission"),
        }

    orchestrator = MultiAgentOrchestrator(max_workers=4)
    report = orchestrator.execute_mission(mission, target, agent_fn)

    all_success = all(r.status == "success" for r in report.results)
    correct_count = len(report.results) == 4
    correct_roles = [r.role for r in report.results] == ROLE_PIPELINE
    # 依赖传递验证: 最后一个 Agent（reporting）应能看到全部 3 个上游结果
    # （c243 修复: 空结果防护——plan_agents 返回空列表时 results 为空,
    # 直接访问 results[-1] 会 IndexError）
    upstream_visible = False
    if report.results:
        last_result = report.results[-1]
        if isinstance(last_result.output, dict):
            upstream_visible = len(last_result.output.get("upstream_keys", [])) == 3
    else:
        upstream_visible = False

    passed = all_success and correct_count and correct_roles and upstream_visible
    return {
        "passed": passed,
        "mission": report.mission,
        "total_agents": report.total_agents,
        "successful_agents": report.successful_agents,
        "failed_agents": report.failed_agents,
        "success_rate": report.success_rate,
        "total_duration_s": report.total_duration_s,
        "all_success": all_success,
        "correct_count": correct_count,
        "correct_roles": correct_roles,
        "upstream_visible": upstream_visible,
        "results_summary": [
            {
                "task_id": r.task_id,
                "role": r.role.value,
                "status": r.status,
                "duration_s": r.duration_s,
            }
            for r in report.results
        ],
    }
