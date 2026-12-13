"""
Multi-Agent Supervisor (Phase 22.1)
====================================

多Agent编排器，增强SubgraphRouter实现智能Agent调度。

核心能力:
- 4种专业Agent: ReconAgent / VulnAgent / ExploitAgent / ComplianceAgent
- 与SubgraphRouter共存（非替换）: Supervisor在SubgraphRouter之上协调Agent
- ArtifactRegistry集成: Agent间数据传递
- 故障恢复: 超时重试 + Agent降级 + 断路器
- SupervisorNode: LangGraph StateGraph节点适配器

用法:
    from .agent_supervisor import AgentSupervisor, AgentType
    supervisor = AgentSupervisor()
    result = await supervisor.orchestrate(target_path, strategy="FULL_PENTEST")

5-LLM CIC共识 (Phase 22 Round 1-2):
  - Oracle(Gemini/Mistral): 非侵入式SubgraphRouter增强
  - Architect(Sonnet 4.6): SupervisorNode注入StateGraph
  - Critic(Opus 4.6): 故障恢复+断路器
  - Shark(Kimi-K2): Agent生命周期管理
  - MiniMax(M2.5): ArtifactRegistry解耦通信
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ============================================================
# Enums & Data Classes
# ============================================================


class AgentType(StrEnum):
    """Agent类型"""

    RECON = "recon"
    VULN = "vulnerability"
    EXPLOIT = "exploit"
    COMPLIANCE = "compliance"


class AgentStatus(StrEnum):
    """Agent状态"""

    IDLE = "idle"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


class TaskPriority(int, Enum):
    """任务优先级"""

    CRITICAL = 0
    HIGH = 1
    MEDIUM = 2
    LOW = 3


@dataclass
class AgentTask:
    """Agent任务"""

    task_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    agent_type: AgentType = AgentType.RECON
    tool_names: List[str] = field(default_factory=list)
    priority: TaskPriority = TaskPriority.MEDIUM
    target_path: str = ""
    context: Dict[str, Any] = field(default_factory=dict)
    depends_on: List[str] = field(default_factory=list)  # task_ids
    status: AgentStatus = AgentStatus.IDLE
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    retries: int = 0
    max_retries: int = 2

    @property
    def duration(self) -> float:
        if self.started_at is None:
            return 0.0
        end = self.completed_at or time.time()
        return end - self.started_at

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "agent_type": self.agent_type.value,
            "tool_count": len(self.tool_names),
            "priority": self.priority.name,
            "status": self.status.value,
            "duration": round(self.duration, 2),
            "retries": self.retries,
            "error": self.error,
        }


@dataclass
class AgentMessage:
    """Agent间消息"""

    msg_id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    sender: AgentType = AgentType.RECON
    receiver: Optional[AgentType] = None  # None = broadcast
    payload: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
    msg_type: str = "data"  # data | artifact | error | control


# ============================================================
# Agent Message Bus
# ============================================================


class AgentMessageBus:
    """Agent间消息总线

    通过ArtifactRegistry + 本地消息队列实现Agent间通信。
    支持点对点和广播两种模式。
    """

    def __init__(self) -> None:
        self._queues: Dict[AgentType, asyncio.Queue] = {
            agent_type: asyncio.Queue(maxsize=100) for agent_type in AgentType
        }
        self._broadcast_log: List[AgentMessage] = []
        self._artifact_cache: Dict[str, Any] = {}

    async def send(self, message: AgentMessage) -> None:
        """发送消息到指定Agent"""
        if message.receiver is None:
            # 广播
            for agent_type, queue in self._queues.items():
                if agent_type != message.sender:
                    try:
                        queue.put_nowait(message)
                    except asyncio.QueueFull:
                        logger.warning(
                            "Queue full for %s, dropping broadcast",
                            agent_type.value,
                        )
            self._broadcast_log.append(message)
        else:
            queue = self._queues.get(message.receiver)
            if queue:
                try:
                    queue.put_nowait(message)
                except asyncio.QueueFull:
                    logger.warning("Queue full for %s", message.receiver.value)

    async def receive(self, agent_type: AgentType, timeout: float = 5.0) -> Optional[AgentMessage]:
        """接收消息"""
        queue = self._queues.get(agent_type)
        if not queue:
            return None
        try:
            return await asyncio.wait_for(queue.get(), timeout=timeout)
        except TimeoutError:
            return None

    def register_artifact(self, name: str, data: Any) -> None:
        """注册artifact到本地缓存（补充ArtifactRegistry）"""
        self._artifact_cache[name] = data
        # 尝试注册到全局ArtifactRegistry
        try:
            from .nodes import ArtifactRegistry

            ArtifactRegistry.register(name, data)
        except (ImportError, Exception):
            pass

    def find_artifact(self, name: str) -> Optional[Any]:
        """查找artifact"""
        # 先查本地缓存
        if name in self._artifact_cache:
            return self._artifact_cache[name]
        # 再查全局ArtifactRegistry
        try:
            from .nodes import ArtifactRegistry

            return ArtifactRegistry.find(name)
        except (ImportError, Exception):
            return None

    def drain_queue(self, agent_type: AgentType) -> List[AgentMessage]:
        """清空队列，返回所有消息"""
        queue = self._queues.get(agent_type)
        if not queue:
            return []
        messages = []
        while not queue.empty():
            try:
                messages.append(queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        return messages

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "queue_sizes": {at.value: self._queues[at].qsize() for at in AgentType},
            "broadcast_count": len(self._broadcast_log),
            "artifact_count": len(self._artifact_cache),
        }


# ============================================================
# Specialized Agent (ABC + 4 Implementations)
# ============================================================


class SpecializedAgent(ABC):
    """专业Agent基类

    每种Agent负责特定分析领域，通过MessageBus通信。
    """

    agent_type: AgentType = AgentType.RECON

    def __init__(
        self,
        agent_type: AgentType,
        message_bus: AgentMessageBus,
        timeout: float = 300.0,
    ):
        self.agent_type = agent_type
        self.message_bus = message_bus
        self.timeout = timeout
        self._status = AgentStatus.IDLE
        self._current_task: Optional[AgentTask] = None

    @property
    def status(self) -> AgentStatus:
        return self._status

    @abstractmethod
    async def execute(self, task: AgentTask) -> Dict[str, Any]:
        """执行任务（子类实现具体分析逻辑）"""

    async def run_task(self, task: AgentTask) -> AgentTask:
        """执行任务的完整生命周期"""
        task.status = AgentStatus.RUNNING
        task.started_at = time.time()
        self._status = AgentStatus.RUNNING
        self._current_task = task

        try:
            result = await asyncio.wait_for(self.execute(task), timeout=self.timeout)
            task.result = result
            task.status = AgentStatus.COMPLETED
            self._status = AgentStatus.COMPLETED

            # 发布结果到MessageBus
            await self.message_bus.send(
                AgentMessage(
                    sender=self.agent_type,
                    payload={"task_id": task.task_id, "summary": self._summarize(result)},
                    msg_type="artifact",
                )
            )

        except TimeoutError:
            task.status = AgentStatus.TIMED_OUT
            task.error = f"Agent {self.agent_type.value} timed out after {self.timeout}s"
            self._status = AgentStatus.TIMED_OUT
            logger.warning(task.error)

        except Exception as exc:
            task.status = AgentStatus.FAILED
            task.error = str(exc)
            self._status = AgentStatus.FAILED
            logger.error("Agent %s failed: %s", self.agent_type.value, exc)

        finally:
            task.completed_at = time.time()
            self._current_task = None

        return task

    def _summarize(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """生成结果摘要（避免传递大量数据）"""
        summary: Dict[str, Any] = {}
        for key in ("findings_count", "total", "status", "tool_results"):
            if key in result:
                val = result[key]
                if isinstance(val, list) and len(val) > 10:
                    summary[key] = f"{len(val)} items"
                else:
                    summary[key] = val
        if not summary:
            summary["keys"] = list(result.keys())[:5]
        return summary

    def reset(self) -> None:
        """重置Agent状态"""
        self._status = AgentStatus.IDLE
        self._current_task = None


class ReconAgent(SpecializedAgent):
    """侦察Agent — 信息收集、表面扫描、权限检查"""

    def __init__(self, message_bus: AgentMessageBus, timeout: float = 300.0) -> None:
        super().__init__(AgentType.RECON, message_bus, timeout)

    async def execute(self, task: AgentTask) -> Dict[str, Any]:
        """执行侦察任务"""
        results: Dict[str, Any] = {
            "agent": self.agent_type.value,
            "target": task.target_path,
            "tool_results": {},
            "findings_count": 0,
        }

        # 收集context中的已有分析结果
        for tool_name in task.tool_names:
            artifact = self.message_bus.find_artifact(f"tool:{tool_name}")
            if artifact:
                results["tool_results"][tool_name] = artifact
                if isinstance(artifact, dict):
                    results["findings_count"] += artifact.get("findings_count", 0)

        # 注册侦察结果到ArtifactRegistry
        self.message_bus.register_artifact(f"recon:{task.task_id}", results)
        return results


class VulnAgent(SpecializedAgent):
    """漏洞检测Agent — 漏洞扫描、模式匹配、CWE映射"""

    def __init__(self, message_bus: AgentMessageBus, timeout: float = 300.0) -> None:
        super().__init__(AgentType.VULN, message_bus, timeout)

    async def execute(self, task: AgentTask) -> Dict[str, Any]:
        results: Dict[str, Any] = {
            "agent": self.agent_type.value,
            "target": task.target_path,
            "tool_results": {},
            "findings_count": 0,
            "severity_distribution": {},
        }

        # 检查侦察结果
        recon_data = self.message_bus.find_artifact(
            f"recon:{task.context.get('recon_task_id', '')}"
        )
        if recon_data:
            results["recon_summary"] = {
                "findings_count": recon_data.get("findings_count", 0),
            }

        for tool_name in task.tool_names:
            artifact = self.message_bus.find_artifact(f"tool:{tool_name}")
            if artifact:
                results["tool_results"][tool_name] = artifact
                if isinstance(artifact, dict):
                    count = artifact.get("findings_count", 0)
                    results["findings_count"] += count

        self.message_bus.register_artifact(f"vuln:{task.task_id}", results)
        return results


class ExploitAgent(SpecializedAgent):
    """漏洞验证Agent — PoC生成、沙箱执行、FP过滤"""

    def __init__(self, message_bus: AgentMessageBus, timeout: float = 300.0) -> None:
        super().__init__(AgentType.EXPLOIT, message_bus, timeout)

    async def execute(self, task: AgentTask) -> Dict[str, Any]:
        results: Dict[str, Any] = {
            "agent": self.agent_type.value,
            "target": task.target_path,
            "verified_findings": [],
            "false_positives": [],
            "verification_rate": 0.0,
        }

        # 获取漏洞检测结果
        vuln_data = self.message_bus.find_artifact(f"vuln:{task.context.get('vuln_task_id', '')}")
        if vuln_data:
            total = vuln_data.get("findings_count", 0)
            # ExploitAgent验证逻辑由SandboxExecutor驱动
            results["total_to_verify"] = total

        for tool_name in task.tool_names:
            artifact = self.message_bus.find_artifact(f"tool:{tool_name}")
            if artifact:
                if isinstance(artifact, dict) and artifact.get("verified"):
                    results["verified_findings"].append(artifact)
                elif isinstance(artifact, dict) and artifact.get("false_positive"):
                    results["false_positives"].append(artifact)

        verified = len(results["verified_findings"])
        fp = len(results["false_positives"])
        total_checked = verified + fp
        results["verification_rate"] = verified / total_checked if total_checked > 0 else 0.0

        self.message_bus.register_artifact(f"exploit:{task.task_id}", results)
        return results


class ComplianceAgent(SpecializedAgent):
    """合规Agent — MASVS/OWASP/GDPR/PCI-DSS检查"""

    def __init__(self, message_bus: AgentMessageBus, timeout: float = 300.0) -> None:
        super().__init__(AgentType.COMPLIANCE, message_bus, timeout)

    async def execute(self, task: AgentTask) -> Dict[str, Any]:
        results: Dict[str, Any] = {
            "agent": self.agent_type.value,
            "target": task.target_path,
            "frameworks_checked": [],
            "compliance_score": 0.0,
            "violations": [],
        }

        for tool_name in task.tool_names:
            artifact = self.message_bus.find_artifact(f"tool:{tool_name}")
            if artifact and isinstance(artifact, dict):
                framework = artifact.get("framework", tool_name)
                results["frameworks_checked"].append(framework)
                violations = artifact.get("violations", [])
                results["violations"].extend(violations)

        total_checks = max(len(results["frameworks_checked"]), 1)
        passed = total_checks - len(results["violations"])
        results["compliance_score"] = max(0.0, passed / total_checks)

        self.message_bus.register_artifact(f"compliance:{task.task_id}", results)
        return results


# Agent工厂
_AGENT_FACTORIES: Dict[AgentType, type] = {
    AgentType.RECON: ReconAgent,
    AgentType.VULN: VulnAgent,
    AgentType.EXPLOIT: ExploitAgent,
    AgentType.COMPLIANCE: ComplianceAgent,
}


# ============================================================
# Agent Pool — 生命周期管理
# ============================================================


class AgentPool:
    """Agent池 — 管理Agent实例的创建、复用和故障恢复

    每种AgentType最多1个活跃实例（单例语义），
    超时或失败时自动重建。
    """

    def __init__(
        self,
        message_bus: AgentMessageBus,
        default_timeout: float = 300.0,
    ):
        self._bus = message_bus
        self._default_timeout = default_timeout
        self._agents: Dict[AgentType, SpecializedAgent] = {}
        self._failure_counts: Dict[AgentType, int] = {at: 0 for at in AgentType}
        self._circuit_open: Dict[AgentType, bool] = {at: False for at in AgentType}
        self._circuit_open_until: Dict[AgentType, float] = {at: 0.0 for at in AgentType}
        self._max_failures: int = 3
        self._circuit_cooldown: float = 60.0  # seconds

    def get_agent(self, agent_type: AgentType) -> Optional[SpecializedAgent]:
        """获取Agent实例（断路器保护）"""
        # 检查断路器
        if self._circuit_open.get(agent_type, False):
            if time.time() < self._circuit_open_until.get(agent_type, 0):
                logger.warning("Circuit breaker OPEN for %s", agent_type.value)
                return None
            # 半开状态，允许一次尝试
            self._circuit_open[agent_type] = False
            logger.info("Circuit breaker HALF-OPEN for %s", agent_type.value)

        agent = self._agents.get(agent_type)
        if agent is None or agent.status in (AgentStatus.FAILED, AgentStatus.TIMED_OUT):
            agent = self._create_agent(agent_type)
            self._agents[agent_type] = agent
        return agent

    def _create_agent(self, agent_type: AgentType) -> SpecializedAgent:
        """创建Agent实例"""
        factory = _AGENT_FACTORIES.get(agent_type)
        if factory is None:
            raise ValueError(f"Unknown agent type: {agent_type}")
        return factory(self._bus, self._default_timeout)

    def report_success(self, agent_type: AgentType) -> None:
        """报告Agent成功（重置失败计数）"""
        self._failure_counts[agent_type] = 0
        if self._circuit_open.get(agent_type, False):
            self._circuit_open[agent_type] = False
            logger.info("Circuit breaker CLOSED for %s", agent_type.value)

    def report_failure(self, agent_type: AgentType) -> None:
        """报告Agent失败（可能触发断路器）"""
        self._failure_counts[agent_type] = self._failure_counts.get(agent_type, 0) + 1
        if self._failure_counts[agent_type] >= self._max_failures:
            self._circuit_open[agent_type] = True
            self._circuit_open_until[agent_type] = time.time() + self._circuit_cooldown
            logger.warning(
                "Circuit breaker OPENED for %s after %d failures",
                agent_type.value,
                self._failure_counts[agent_type],
            )
            # 重建Agent
            self._agents.pop(agent_type, None)

    def reset_all(self) -> None:
        """重置所有Agent"""
        for agent in self._agents.values():
            agent.reset()
        self._failure_counts = {at: 0 for at in AgentType}
        self._circuit_open = {at: False for at in AgentType}

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "agents": {
                at.value: {
                    "status": (
                        self._agents[at].status.value if at in self._agents else "not_created"
                    ),
                    "failures": self._failure_counts.get(at, 0),
                    "circuit_open": self._circuit_open.get(at, False),
                }
                for at in AgentType
            },
        }


# ============================================================
# Agent Supervisor — 核心编排器
# ============================================================

# SubgraphType → AgentType 映射
_SUBGRAPH_AGENT_MAP: Dict[str, AgentType] = {
    "core": AgentType.RECON,
    "dynamic_analysis": AgentType.EXPLOIT,
    "ai_analysis": AgentType.VULN,
    "compliance_check": AgentType.COMPLIANCE,
    "verification": AgentType.EXPLOIT,
}


class AgentSupervisor:
    """Multi-Agent Supervisor

    在SubgraphRouter之上协调4种专业Agent，实现:
    1. 根据策略和SubgraphRouter的路由结果分配任务给Agent
    2. 管理Agent间依赖（Recon→Vuln→Exploit→Compliance）
    3. 通过AgentPool处理Agent故障恢复
    4. 汇总所有Agent结果生成统一报告
    """

    def __init__(
        self,
        message_bus: Optional[AgentMessageBus] = None,
        agent_pool: Optional[AgentPool] = None,
        max_concurrent: int = 2,
    ):
        self._bus = message_bus or AgentMessageBus()
        self._pool = agent_pool or AgentPool(self._bus)
        self._max_concurrent = max_concurrent
        self._task_log: List[AgentTask] = []
        self._semaphore = asyncio.Semaphore(max_concurrent)

    async def orchestrate(
        self,
        target_path: str,
        strategy: str = "FULL_PENTEST",
        tool_names: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """编排完整分析流程

        Steps:
        1. 使用SubgraphRouter路由工具
        2. 将子图分配映射到AgentType
        3. 按依赖顺序执行Agent
        4. 汇总结果
        """
        start_time = time.time()

        # 1. 路由工具到子图
        if tool_names is None:
            tool_names = []

        routing_result = self._route_tools(tool_names, strategy)

        # 2. 创建AgentTask列表
        tasks = self._create_tasks(routing_result, target_path)

        # 3. 按依赖顺序执行
        completed_tasks = await self._execute_tasks(tasks)

        # 4. 汇总
        elapsed = time.time() - start_time
        return self._aggregate_results(completed_tasks, strategy, elapsed)

    def _route_tools(self, tool_names: List[str], strategy: str) -> Dict[str, List[str]]:
        """使用SubgraphRouter路由工具"""
        try:
            from .subgraph_router import SubgraphRouter

            router = SubgraphRouter()
            result = router.route_tools(tool_names, strategy)
            grouped: Dict[str, List[str]] = {}
            for sg_plan in result.subgraphs:
                grouped[sg_plan.subgraph.value] = sg_plan.tools
            return grouped
        except (ImportError, Exception) as exc:
            logger.warning("SubgraphRouter unavailable: %s", exc)
            return {"core": tool_names}

    def _create_tasks(
        self,
        routing: Dict[str, List[str]],
        target_path: str,
    ) -> List[AgentTask]:
        """从路由结果创建AgentTask列表"""
        tasks: List[AgentTask] = []
        task_map: Dict[AgentType, str] = {}

        # 标准依赖链: RECON → VULN → EXPLOIT → COMPLIANCE
        dependency_chain = [
            AgentType.RECON,
            AgentType.VULN,
            AgentType.EXPLOIT,
            AgentType.COMPLIANCE,
        ]

        for subgraph_name, tools in routing.items():
            if not tools:
                continue
            agent_type = _SUBGRAPH_AGENT_MAP.get(subgraph_name, AgentType.RECON)

            # 计算依赖
            depends: List[str] = []
            idx = dependency_chain.index(agent_type) if agent_type in dependency_chain else -1
            if idx > 0:
                prev_type = dependency_chain[idx - 1]
                prev_task_id = task_map.get(prev_type)
                if prev_task_id:
                    depends.append(prev_task_id)

            task = AgentTask(
                agent_type=agent_type,
                tool_names=tools,
                target_path=target_path,
                depends_on=depends,
                priority=TaskPriority(min(idx, 3)) if idx >= 0 else TaskPriority.MEDIUM,
            )
            tasks.append(task)
            task_map[agent_type] = task.task_id

        # 设置context中的前置task_id
        for task in tasks:
            if task.agent_type == AgentType.VULN:
                recon_id = task_map.get(AgentType.RECON, "")
                task.context["recon_task_id"] = recon_id
            elif task.agent_type == AgentType.EXPLOIT:
                vuln_id = task_map.get(AgentType.VULN, "")
                task.context["vuln_task_id"] = vuln_id

        return tasks

    async def _execute_tasks(self, tasks: List[AgentTask]) -> List[AgentTask]:
        """按依赖顺序执行任务"""
        completed: Dict[str, AgentTask] = {}
        remaining = list(tasks)

        while remaining:
            # 找出所有依赖已满足的任务
            ready = [t for t in remaining if all(dep_id in completed for dep_id in t.depends_on)]

            if not ready:
                # 死锁检测
                logger.error(
                    "Deadlock detected: %d tasks remaining but none ready",
                    len(remaining),
                )
                for t in remaining:
                    t.status = AgentStatus.FAILED
                    t.error = "Deadlock: unresolvable dependency"
                    completed[t.task_id] = t
                break

            # 并发执行ready任务（受semaphore限制）
            results = await asyncio.gather(
                *(self._run_with_retry(t) for t in ready),
                return_exceptions=True,
            )

            for task, result in zip(ready, results):
                if isinstance(result, Exception):
                    task.status = AgentStatus.FAILED
                    task.error = str(result)
                elif isinstance(result, AgentTask):
                    task = result
                completed[task.task_id] = task
                remaining.remove(task if task in remaining else ready[ready.index(task)])
                self._task_log.append(task)

        return list(completed.values())

    async def _run_with_retry(self, task: AgentTask) -> AgentTask:
        """执行任务（含重试逻辑）"""
        async with self._semaphore:
            while task.retries <= task.max_retries:
                agent = self._pool.get_agent(task.agent_type)
                if agent is None:
                    task.status = AgentStatus.FAILED
                    task.error = f"Circuit breaker open for {task.agent_type.value}"
                    return task

                result_task = await agent.run_task(task)

                if result_task.status == AgentStatus.COMPLETED:
                    self._pool.report_success(task.agent_type)
                    return result_task

                # 失败 → 重试
                self._pool.report_failure(task.agent_type)
                task.retries += 1
                if task.retries <= task.max_retries:
                    logger.info(
                        "Retrying %s task (attempt %d/%d)",
                        task.agent_type.value,
                        task.retries,
                        task.max_retries,
                    )
                    task.status = AgentStatus.IDLE
                    agent.reset()
                    await asyncio.sleep(0.1 * task.retries)  # backoff

            return task

    def _aggregate_results(
        self,
        tasks: List[AgentTask],
        strategy: str,
        elapsed: float,
    ) -> Dict[str, Any]:
        """汇总所有Agent结果"""
        total_findings = 0
        agent_results: Dict[str, Any] = {}

        for task in tasks:
            key = task.agent_type.value
            agent_results[key] = task.to_dict()
            if task.result:
                total_findings += task.result.get("findings_count", 0)
                agent_results[key]["result_summary"] = {
                    k: v for k, v in task.result.items() if k not in ("tool_results",)
                }

        completed = sum(1 for t in tasks if t.status == AgentStatus.COMPLETED)
        failed = sum(1 for t in tasks if t.status == AgentStatus.FAILED)

        return {
            "strategy": strategy,
            "total_agents": len(tasks),
            "completed": completed,
            "failed": failed,
            "total_findings": total_findings,
            "elapsed_seconds": round(elapsed, 2),
            "agents": agent_results,
            "pool_stats": self._pool.stats,
            "bus_stats": self._bus.stats,
        }

    @property
    def task_history(self) -> List[Dict[str, Any]]:
        return [t.to_dict() for t in self._task_log]


# ============================================================
# SupervisorNode — LangGraph StateGraph 适配器
# ============================================================


class SupervisorNode:
    """LangGraph StateGraph节点适配器 (Phase 19增强)

    将AgentSupervisor封装为LangGraph节点，
    支持两种模式:
    - plan: 仅规划Agent分工和工具优先级,注入state.metadata供Agent参考
    - orchestrate: 完整编排(原有行为)

    用法:
        # 规划模式 — 插入graph中planner和agent之间
        node = SupervisorNode(mode="plan")
        graph.add_node("supervisor", node)

        # 编排模式 — 独立运行
        node = SupervisorNode(mode="orchestrate")
        result = await node(state)
    """

    def __init__(
        self,
        supervisor: Optional[AgentSupervisor] = None,
        enabled: bool = True,
        mode: str = "plan",
    ):
        self._supervisor = supervisor or AgentSupervisor()
        self._enabled = enabled
        self._mode = mode  # "plan" or "orchestrate"

    async def __call__(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """作为LangGraph节点执行"""
        if not self._enabled:
            return state

        target = state.get("target_path", state.get("file_path", ""))
        strategy = state.get("strategy", "FULL_PENTEST")
        tool_names = state.get("selected_tools", [])

        # 从metadata获取策略(sentinel_analyze注入)
        _meta = state.get("metadata", {})
        if not strategy or strategy == "FULL_PENTEST":
            strategy = _meta.get("forced_strategy") or strategy
        if not target:
            target = _meta.get("apk_path", "")

        try:
            if self._mode == "plan":
                plan = self._create_plan(target, strategy, tool_names)
                # 注入规划到metadata,供Agent节点读取
                if "metadata" not in state:
                    state["metadata"] = {}
                state["metadata"]["supervisor_plan"] = plan

                # Phase 19: 将supervisor指导注入messages,供Agent LLM参考
                guidance_msg = self._format_guidance_message(plan)
                if guidance_msg and "messages" in state:
                    from langchain_core.messages import SystemMessage

                    state["messages"].append(SystemMessage(content=guidance_msg))

                logger.info(
                    "[SupervisorNode] Plan mode: %d agents, %d priority tools, guidance=%s",
                    len(plan.get("domain_agents", [])),
                    len(plan.get("priority_tools", [])),
                    plan.get("execution_order", "N/A"),
                )
            else:
                result = await self._supervisor.orchestrate(
                    target_path=target,
                    strategy=strategy,
                    tool_names=tool_names,
                )
                state["supervisor_result"] = result
                state["supervisor_findings"] = result.get("total_findings", 0)

        except Exception as exc:
            logger.error("SupervisorNode failed: %s", exc)
            state["supervisor_error"] = str(exc)

        return state

    def _create_plan(
        self,
        target_path: str,
        strategy: str,
        tool_names: List[str],
    ) -> Dict[str, Any]:
        """创建分析规划(不执行)

        根据策略和工具列表,规划:
        1. 需要哪些domain agents
        2. 工具执行优先级
        3. Agent间依赖关系
        4. 对ReAct Agent的指导建议
        """
        # 路由工具到子图 → 确定需要的Agent
        routing = self._supervisor._route_tools(tool_names, strategy)
        tasks = self._supervisor._create_tasks(routing, target_path)

        # 构建规划
        domain_agents = []
        priority_tools: List[str] = []
        agent_tool_map: Dict[str, List[str]] = {}

        # 按依赖链排序
        dependency_order = ["recon", "vulnerability", "exploit", "compliance"]

        for task in sorted(
            tasks,
            key=lambda t: (
                dependency_order.index(t.agent_type.value)
                if t.agent_type.value in dependency_order
                else 99
            ),
        ):
            agent_info = {
                "type": task.agent_type.value,
                "tool_count": len(task.tool_names),
                "priority": task.priority.name,
                "depends_on": [t.agent_type.value for t in tasks if t.task_id in task.depends_on],
            }
            domain_agents.append(agent_info)
            agent_tool_map[task.agent_type.value] = task.tool_names
            # Recon工具高优先级
            if task.agent_type == AgentType.RECON:
                priority_tools.extend(task.tool_names[:10])

        # 策略特定指导
        strategy_guidance = _STRATEGY_GUIDANCE.get(
            strategy,
            "按默认ReAct循环执行,优先侦察工具再深入分析。",
        )

        return {
            "domain_agents": domain_agents,
            "priority_tools": priority_tools[:20],
            "agent_tool_map": agent_tool_map,
            "execution_order": " → ".join(a["type"] for a in domain_agents),
            "strategy": strategy,
            "guidance": strategy_guidance,
        }

    def _format_guidance_message(self, plan: Dict[str, Any]) -> str:
        """将规划转为Agent可读的指导消息"""
        parts = ["[Multi-Agent Supervisor 分析规划]"]

        guidance = plan.get("guidance", "")
        if guidance:
            parts.append(f"策略指导: {guidance}")

        order = plan.get("execution_order", "")
        if order:
            parts.append(f"Agent执行顺序: {order}")

        priority = plan.get("priority_tools", [])
        if priority:
            parts.append(f"优先工具(前{len(priority)}个): {', '.join(priority)}")

        agents = plan.get("domain_agents", [])
        if agents:
            agent_summary = "; ".join(
                f"{a['type']}({a['tool_count']}tools,{a['priority']})" for a in agents
            )
            parts.append(f"Domain Agents: {agent_summary}")

        return "\n".join(parts)

    @property
    def supervisor(self) -> AgentSupervisor:
        return self._supervisor


# 策略指导映射
_STRATEGY_GUIDANCE: Dict[str, str] = {
    "FULL_PENTEST": (
        "全面渗透测试: 先用侦察工具(init_workspace/detect_format/manifest)收集信息, "
        "再深入漏洞扫描(smali/native/crypto), 然后验证(sandbox/frida), 最后合规检查。"
        "优先覆盖所有MASVS维度。"
    ),
    "FINANCIAL_DEEP": (
        "金融深度分析: 重点关注加密实现(AES/RSA/TLS)、数据存储(SharedPrefs/SQLite)、"
        "网络安全(证书固定/MITM)、认证机制。优先执行crypto和network相关工具。"
    ),
    "STANDARD_STATIC": ("标准静态分析: 快速收集信息→广度优先扫描→生成报告。不需要动态分析工具。"),
    "DEEP_UNPACK": (
        "脱壳优先: 先检测加壳类型, 尝试自动脱壳, 再进行标准分析。"
        "优先执行packer/obfuscation相关工具。"
    ),
    "BINARY_STATIC": (
        "二进制静态分析: 使用r2/angr/capstone进行反汇编和符号分析。"
        "重点关注内存安全、格式化字符串、整数溢出。"
    ),
    "FIRMWARE_ANALYSIS": (
        "固件分析: 先提取文件系统, 扫描凭证和后门, 分析二进制组件, "
        "检查配置安全性。如有仿真环境则进行动态测试。"
    ),
}


# ============================================================
# Convenience Functions
# ============================================================


def create_supervisor(
    max_concurrent: int = 2,
    agent_timeout: float = 300.0,
) -> AgentSupervisor:
    """创建配置好的AgentSupervisor实例"""
    bus = AgentMessageBus()
    pool = AgentPool(bus, default_timeout=agent_timeout)
    return AgentSupervisor(
        message_bus=bus,
        agent_pool=pool,
        max_concurrent=max_concurrent,
    )


def create_supervisor_node(
    max_concurrent: int = 2,
    enabled: bool = True,
    mode: str = "plan",
) -> SupervisorNode:
    """创建SupervisorNode（可直接注入StateGraph）

    Args:
        max_concurrent: 最大并发Agent数
        enabled: 是否启用
        mode: "plan"(规划注入) 或 "orchestrate"(完整编排)
    """
    supervisor = create_supervisor(max_concurrent=max_concurrent)
    return SupervisorNode(supervisor=supervisor, enabled=enabled, mode=mode)
