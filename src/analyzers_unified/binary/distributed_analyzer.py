#!/usr/bin/env python3
"""
分布式分析节点引擎 - N19 组件
=============================

此模块实现分布式二进制分析框架，支持多个Worker节点的注册、发现、任务调度、
负载均衡和结果合并。适用于大规模样本分析场景。

功能特性：
1. Worker节点注册和发现
2. 按优先级和能力匹配的任务调度
3. 多种负载均衡策略（轮询、最小负载、能力匹配）
4. 任务拆分和子任务管理
5. 分析结果合并和聚合
6. 自动故障恢复和重试
7. 节点健康检查和心跳
8. 任务状态追踪
"""

import logging
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class NodeStatus(Enum):
    """节点状态枚举"""

    ONLINE = auto()  # 在线可用
    OFFLINE = auto()  # 离线不可用
    BUSY = auto()  # 忙碌中
    DRAINING = auto()  # 正在耗尽（不接收新任务）
    UNHEALTHY = auto()  # 不健康


class LoadBalanceStrategy(Enum):
    """负载均衡策略"""

    ROUND_ROBIN = auto()  # 轮询
    LEAST_LOADED = auto()  # 最小负载
    CAPABILITY_MATCH = auto()  # 能力匹配
    RANDOM = auto()  # 随机


class TaskPriority(Enum):
    """任务优先级"""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class TaskStatus(Enum):
    """任务状态"""

    PENDING = auto()  # 待处理
    ASSIGNED = auto()  # 已分配
    RUNNING = auto()  # 运行中
    COMPLETED = auto()  # 已完成
    FAILED = auto()  # 失败
    CANCELLED = auto()  # 已取消


@dataclass
class WorkerNode:
    """Worker节点信息"""

    node_id: str
    name: str
    capabilities: Set[str]  # e.g., {'elf', 'pe', 'apk'}
    status: NodeStatus = NodeStatus.ONLINE
    current_load: int = 0
    max_load: int = 10
    last_heartbeat: float = field(default_factory=time.time)
    total_tasks_completed: int = 0
    failed_tasks: int = 0

    def is_available(self) -> bool:
        """检查节点是否可接收新任务"""
        return self.status == NodeStatus.ONLINE and self.current_load < self.max_load

    def can_handle(self, analysis_types: Set[str]) -> bool:
        """检查节点是否支持指定的分析类型"""
        return analysis_types.issubset(self.capabilities)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "node_id": self.node_id,
            "name": self.name,
            "capabilities": list(self.capabilities),
            "status": self.status.name,
            "current_load": self.current_load,
            "max_load": self.max_load,
            "last_heartbeat": self.last_heartbeat,
            "total_tasks_completed": self.total_tasks_completed,
            "failed_tasks": self.failed_tasks,
        }


@dataclass
class AnalysisTask:
    """分析任务"""

    task_id: str
    priority: TaskPriority
    target_file: str
    analysis_types: Set[str]
    status: TaskStatus = TaskStatus.PENDING
    assigned_node: Optional[str] = None
    result: Optional[Dict[str, Any]] = None
    retries: int = 0
    max_retries: int = 3
    created_at: float = field(default_factory=time.time)
    completed_at: Optional[float] = None
    subtasks: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "task_id": self.task_id,
            "priority": self.priority.name,
            "target_file": self.target_file,
            "analysis_types": list(self.analysis_types),
            "status": self.status.name,
            "assigned_node": self.assigned_node,
            "result": self.result,
            "retries": self.retries,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
            "subtasks": self.subtasks,
        }


@dataclass
class DistributedResult:
    """分布式分析结果"""

    tasks: List[AnalysisTask]
    merged_findings: Dict[str, Any]
    node_stats: Dict[str, Dict[str, Any]]
    risk_score: float
    risk_summary: str
    total_time: float

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "tasks": [t.to_dict() for t in self.tasks],
            "merged_findings": self.merged_findings,
            "node_stats": self.node_stats,
            "risk_score": self.risk_score,
            "risk_summary": self.risk_summary,
            "total_time": self.total_time,
        }


class DistributedAnalyzer:
    """分布式分析器主类"""

    def __init__(
        self, strategy: LoadBalanceStrategy = LoadBalanceStrategy.CAPABILITY_MATCH
    ) -> None:
        """初始化分布式分析器

        Args:
            strategy: 负载均衡策略
        """
        self.strategy = strategy
        self.nodes: Dict[str, WorkerNode] = {}
        self.tasks: Dict[str, AnalysisTask] = {}
        self.round_robin_index = 0
        self.task_queue: List[AnalysisTask] = []
        self.heartbeat_timeout = 30.0  # 秒

    def register_node(self, name: str, capabilities: Set[str], max_load: int = 10) -> str:
        """注册新的Worker节点

        Args:
            name: 节点名称
            capabilities: 节点支持的分析类型
            max_load: 最大并发任务数

        Returns:
            节点ID
        """
        node_id = str(uuid.uuid4())
        self.nodes[node_id] = WorkerNode(
            node_id=node_id, name=name, capabilities=capabilities, max_load=max_load
        )
        logger.info(f"Registered node {node_id} ({name}) with capabilities {capabilities}")
        return node_id

    def unregister_node(self, node_id: str) -> bool:
        """注销Worker节点

        Args:
            node_id: 节点ID

        Returns:
            是否成功注销
        """
        if node_id in self.nodes:
            del self.nodes[node_id]
            logger.info(f"Unregistered node {node_id}")
            return True
        return False

    def get_node_stats(self) -> Dict[str, Dict[str, Any]]:
        """获取所有节点的统计信息

        Returns:
            节点统计字典
        """
        stats = {}
        for node_id, node in self.nodes.items():
            stats[node_id] = {
                "name": node.name,
                "status": node.status.name,
                "current_load": node.current_load,
                "max_load": node.max_load,
                "utilization": node.current_load / node.max_load if node.max_load > 0 else 0,
                "total_completed": node.total_tasks_completed,
                "failed": node.failed_tasks,
                "success_rate": (node.total_tasks_completed - node.failed_tasks)
                / max(1, node.total_tasks_completed),
            }
        return stats

    def submit_task(
        self,
        target_file: str,
        analysis_types: Set[str],
        priority: TaskPriority = TaskPriority.MEDIUM,
    ) -> str:
        """提交分析任务

        Args:
            target_file: 目标文件路径
            analysis_types: 分析类型集合
            priority: 任务优先级

        Returns:
            任务ID
        """
        task_id = str(uuid.uuid4())
        task = AnalysisTask(
            task_id=task_id,
            priority=priority,
            target_file=target_file,
            analysis_types=analysis_types,
        )
        self.tasks[task_id] = task
        self.task_queue.append(task)
        # 按优先级排序任务队列
        self._sort_task_queue()
        logger.info(f"Submitted task {task_id} for {target_file}")
        return task_id

    def _sort_task_queue(self) -> None:
        """按优先级排序任务队列"""
        self.task_queue.sort(key=lambda t: t.priority.value, reverse=True)

    def assign_tasks(self) -> Dict[str, List[str]]:
        """将待处理任务分配给Worker节点

        Returns:
            分配结果字典 {node_id: [task_ids]}
        """
        assignments = defaultdict(list)
        self._check_node_health()

        # 处理待处理任务
        remaining_tasks = []
        for task in self.task_queue:
            if task.status == TaskStatus.PENDING:
                node_id = self._select_node(task)
                if node_id:
                    self._assign_task_to_node(task, node_id)
                    assignments[node_id].append(task.task_id)
                else:
                    remaining_tasks.append(task)
            else:
                remaining_tasks.append(task)

        self.task_queue = remaining_tasks
        logger.info(f"Assigned {sum(len(v) for v in assignments.values())} tasks")
        return dict(assignments)

    def _select_node(self, task: AnalysisTask) -> Optional[str]:
        """根据策略选择合适的节点

        Args:
            task: 分析任务

        Returns:
            节点ID或None
        """
        if self.strategy == LoadBalanceStrategy.ROUND_ROBIN:
            return self._select_round_robin(task)
        if self.strategy == LoadBalanceStrategy.LEAST_LOADED:
            return self._select_least_loaded(task)
        if self.strategy == LoadBalanceStrategy.CAPABILITY_MATCH:
            return self._select_capability_match(task)
        # RANDOM
        return self._select_random(task)

    def _select_round_robin(self, task: AnalysisTask) -> Optional[str]:
        """轮询选择节点"""
        available_nodes = self._get_available_nodes(task)
        if not available_nodes:
            return None

        selected = available_nodes[self.round_robin_index % len(available_nodes)]
        self.round_robin_index += 1
        return selected.node_id

    def _select_least_loaded(self, task: AnalysisTask) -> Optional[str]:
        """选择负载最低的节点"""
        available_nodes = self._get_available_nodes(task)
        if not available_nodes:
            return None

        return min(available_nodes, key=lambda n: n.current_load).node_id

    def _select_capability_match(self, task: AnalysisTask) -> Optional[str]:
        """选择能力匹配最好的节点"""
        available_nodes = self._get_available_nodes(task)
        if not available_nodes:
            return None

        # 优先选择能力匹配且负载最低的节点
        return min(available_nodes, key=lambda n: n.current_load).node_id

    def _select_random(self, task: AnalysisTask) -> Optional[str]:
        """随机选择节点"""
        available_nodes = self._get_available_nodes(task)
        if not available_nodes:
            return None

        import random

        return random.choice(available_nodes).node_id

    def _get_available_nodes(self, task: AnalysisTask) -> List[WorkerNode]:
        """获取可用节点列表

        Args:
            task: 分析任务

        Returns:
            能够处理该任务的可用节点列表
        """
        return [
            node
            for node in self.nodes.values()
            if node.is_available() and node.can_handle(task.analysis_types)
        ]

    def _assign_task_to_node(self, task: AnalysisTask, node_id: str) -> None:
        """将任务分配给节点

        Args:
            task: 分析任务
            node_id: 节点ID
        """
        task.status = TaskStatus.ASSIGNED
        task.assigned_node = node_id
        node = self.nodes[node_id]
        node.current_load += 1
        logger.debug(f"Assigned task {task.task_id} to node {node_id}")

    def _check_node_health(self) -> None:
        """检查节点健康状态"""
        current_time = time.time()
        for node in self.nodes.values():
            if current_time - node.last_heartbeat > self.heartbeat_timeout:
                if node.status != NodeStatus.UNHEALTHY:
                    logger.warning(f"Node {node.node_id} heartbeat timeout")
                    node.status = NodeStatus.UNHEALTHY
            elif node.status == NodeStatus.UNHEALTHY:
                # 恢复状态
                node.status = NodeStatus.ONLINE
                logger.info(f"Node {node.node_id} recovered")

    def mark_task_running(self, task_id: str) -> bool:
        """标记任务为运行中

        Args:
            task_id: 任务ID

        Returns:
            是否成功
        """
        if task_id not in self.tasks:
            return False

        task = self.tasks[task_id]
        task.status = TaskStatus.RUNNING
        return True

    def mark_task_completed(self, task_id: str, result: Dict[str, Any]) -> bool:
        """标记任务为已完成

        Args:
            task_id: 任务ID
            result: 分析结果

        Returns:
            是否成功
        """
        if task_id not in self.tasks:
            return False

        task = self.tasks[task_id]
        task.status = TaskStatus.COMPLETED
        task.result = result
        task.completed_at = time.time()

        # 更新节点统计
        if task.assigned_node and task.assigned_node in self.nodes:
            node = self.nodes[task.assigned_node]
            node.current_load -= 1
            node.total_tasks_completed += 1
            node.last_heartbeat = time.time()

        logger.info(f"Task {task_id} completed")
        return True

    def mark_task_failed(self, task_id: str, error: str) -> bool:
        """标记任务为失败

        Args:
            task_id: 任务ID
            error: 错误信息

        Returns:
            是否成功
        """
        if task_id not in self.tasks:
            return False

        task = self.tasks[task_id]

        # 更新节点统计
        if task.assigned_node and task.assigned_node in self.nodes:
            node = self.nodes[task.assigned_node]
            node.current_load -= 1
            node.failed_tasks += 1

        # 自动重试
        if task.retries < task.max_retries:
            task.retries += 1
            task.status = TaskStatus.PENDING
            task.assigned_node = None
            self.task_queue.append(task)
            self._sort_task_queue()
            logger.info(f"Task {task_id} retrying (attempt {task.retries})")
            return True
        task.status = TaskStatus.FAILED
        task.result = {"error": error}
        task.completed_at = time.time()
        logger.error(f"Task {task_id} failed after {task.max_retries} retries: {error}")
        return False

    def split_task(self, task_id: str, num_subtasks: int) -> List[str]:
        """拆分任务为子任务

        Args:
            task_id: 任务ID
            num_subtasks: 子任务数量

        Returns:
            子任务ID列表
        """
        if task_id not in self.tasks or num_subtasks <= 0:
            return []

        parent_task = self.tasks[task_id]
        subtask_ids = []

        # 创建子任务（简化实现：每个子任务处理同一文件的不同分析类型子集）
        analysis_types = list(parent_task.analysis_types)
        types_per_subtask = max(1, len(analysis_types) // num_subtasks)

        for i in range(num_subtasks):
            start_idx = i * types_per_subtask
            end_idx = start_idx + types_per_subtask if i < num_subtasks - 1 else len(analysis_types)

            subtask_types = set(analysis_types[start_idx:end_idx])
            if not subtask_types:
                continue

            subtask_id = str(uuid.uuid4())
            subtask = AnalysisTask(
                task_id=subtask_id,
                priority=parent_task.priority,
                target_file=parent_task.target_file,
                analysis_types=subtask_types,
            )
            self.tasks[subtask_id] = subtask
            self.task_queue.append(subtask)
            subtask_ids.append(subtask_id)

        parent_task.subtasks = subtask_ids
        self._sort_task_queue()
        logger.info(f"Split task {task_id} into {len(subtask_ids)} subtasks")
        return subtask_ids

    def merge_results(self, task_ids: List[str]) -> DistributedResult:
        """合并多个任务的结果

        Args:
            task_ids: 任务ID列表

        Returns:
            合并后的结果
        """
        tasks = [self.tasks[tid] for tid in task_ids if tid in self.tasks]

        # 合并findings
        merged_findings = {
            "static_analysis": {},
            "dynamic_analysis": {},
            "vulnerabilities": [],
            "iocs": [],
        }

        risk_scores = []
        total_time = 0

        for task in tasks:
            if task.result:
                # 合并静态分析结果
                if "static" in task.result:
                    merged_findings["static_analysis"].update(task.result.get("static", {}))

                # 合并动态分析结果
                if "dynamic" in task.result:
                    merged_findings["dynamic_analysis"].update(task.result.get("dynamic", {}))

                # 收集漏洞
                if "vulnerabilities" in task.result:
                    merged_findings["vulnerabilities"].extend(task.result["vulnerabilities"])

                # 收集IoC
                if "iocs" in task.result:
                    merged_findings["iocs"].extend(task.result["iocs"])

                # 收集风险评分
                if "risk_score" in task.result:
                    risk_scores.append(task.result["risk_score"])

            total_time += task.completed_at - task.created_at if task.completed_at else 0

        # 计算平均风险评分
        avg_risk_score = sum(risk_scores) / len(risk_scores) if risk_scores else 0

        # 生成风险摘要
        risk_summary = self._generate_risk_summary(avg_risk_score, merged_findings)

        # 获取节点统计
        node_stats = self.get_node_stats()

        result = DistributedResult(
            tasks=tasks,
            merged_findings=merged_findings,
            node_stats=node_stats,
            risk_score=avg_risk_score,
            risk_summary=risk_summary,
            total_time=total_time,
        )

        logger.info(f"Merged results from {len(tasks)} tasks, risk_score={avg_risk_score:.2f}")
        return result

    def _generate_risk_summary(self, risk_score: float, findings: Dict[str, Any]) -> str:
        """生成风险摘要

        Args:
            risk_score: 风险评分
            findings: 发现的信息

        Returns:
            风险摘要字符串
        """
        vuln_count = len(findings.get("vulnerabilities", []))
        ioc_count = len(findings.get("iocs", []))

        if risk_score >= 8:
            level = "CRITICAL"
        elif risk_score >= 6:
            level = "HIGH"
        elif risk_score >= 4:
            level = "MEDIUM"
        else:
            level = "LOW"

        return (
            f"{level}: Risk score {risk_score:.2f}, "
            f"{vuln_count} vulnerabilities, {ioc_count} IoCs detected"
        )

    def get_summary(self) -> Dict[str, Any]:
        """获取系统摘要

        Returns:
            系统摘要信息
        """
        node_stats = self.get_node_stats()
        completed_tasks = [t for t in self.tasks.values() if t.status == TaskStatus.COMPLETED]
        failed_tasks = [t for t in self.tasks.values() if t.status == TaskStatus.FAILED]

        total_success = len(completed_tasks)
        total_failed = len(failed_tasks)
        total_tasks = len(self.tasks)

        return {
            "total_nodes": len(self.nodes),
            "online_nodes": len([n for n in self.nodes.values() if n.status == NodeStatus.ONLINE]),
            "total_tasks": total_tasks,
            "completed_tasks": total_success,
            "failed_tasks": total_failed,
            "pending_tasks": len(self.task_queue),
            "success_rate": total_success / max(1, total_tasks),
            "node_stats": node_stats,
            "strategy": self.strategy.name,
        }
