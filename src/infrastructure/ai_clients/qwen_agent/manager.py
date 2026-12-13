#!/usr/bin/env python3
"""
Qwen-Agent集成管理器
-----------------

提供Qwen-Agent多智能体框架的核心管理功能，包括agent创建、任务调度、协作协调等。

作者: Claude
日期: 2025-05-29
"""

import asyncio
import json
import logging
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union


# Qwen-Agent导入
try:
    from qwen_agent import Agent
    from qwen_agent.llm import get_chat_model
    from qwen_agent.memory import Memory
    from qwen_agent.tools import BaseTool

    QWEN_AGENT_AVAILABLE = True
except ImportError:
    QWEN_AGENT_AVAILABLE = False
    Agent = object
    Memory = object
    BaseTool = object
    get_chat_model = None
    logging.warning("qwen-agent不可用，请安装: pip install qwen-agent")

from .config import (
    QwenAgentConfig,
    QwenAgentType,
    QwenModelConfig,
    QwenMultiAgentConfig,
    qwen_config_manager,
)


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class TaskResult:
    """任务结果数据类"""

    task_id: str
    agent_name: str
    agent_type: QwenAgentType
    result: Any
    confidence: float
    execution_time: float
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AnalysisTask:
    """分析任务数据类"""

    task_id: str
    task_type: str
    description: str
    input_data: Any
    required_capabilities: List[str]
    priority: int = 1
    timeout: int = 120
    metadata: Dict[str, Any] = field(default_factory=dict)


class QwenAgentInstance:
    """Qwen Agent实例包装器"""

    def __init__(self, config: QwenAgentConfig) -> None:
        """
        初始化Agent实例

        Args:
            config: Agent配置
        """
        self.config = config
        self.agent = None
        self.memory = None
        self.is_initialized = False
        self.stats = {
            "total_tasks": 0,
            "successful_tasks": 0,
            "failed_tasks": 0,
            "avg_execution_time": 0.0,
            "last_activity": 0,
        }

        # 初始化Agent
        # 暂时禁用qwen-agent直接创建，使用自实现
        # self._initialize_agent()

    def _initialize_agent(self) -> None:
        """初始化Qwen Agent"""
        if not QWEN_AGENT_AVAILABLE:
            raise ImportError("qwen-agent不可用")

        try:
            # 准备模型配置
            model_config = {
                "model": self.config.model.value,
                "api_key": self.config.api_key,
                "base_url": self.config.api_base,
                "model_kwargs": {
                    "temperature": self.config.temperature,
                    "max_tokens": self.config.max_tokens,
                    "top_p": self.config.top_p,
                },
            }

            # 创建LLM
            llm = get_chat_model(model_config)

            # 创建内存
            self.memory = Memory()

            # 创建Agent
            self.agent = Agent(
                llm=llm,
                name=self.config.agent_name,
                description=self.config.system_prompt,
                memory=self.memory,
                tools=self._get_tools(),
            )

            self.is_initialized = True
            logger.info(f"Agent {self.config.agent_name} 初始化成功")

        except Exception as e:
            logger.error(f"Agent {self.config.agent_name} 初始化失败: {e}")
            raise

    def _get_tools(self) -> List[BaseTool]:
        """获取Agent工具"""
        tools = []

        # 这里需要根据config.tools配置加载对应的工具
        # 暂时返回空列表，后续可以集成具体的工具实现
        for tool_name in self.config.tools:
            # 工具加载逻辑实现见集成模块
            pass

        return tools

    async def execute_task(self, task: AnalysisTask) -> TaskResult:
        """
        执行分析任务

        Args:
            task: 分析任务

        Returns:
            任务结果
        """
        start_time = time.time()
        self.stats["total_tasks"] += 1
        self.stats["last_activity"] = start_time

        try:
            # 构建任务提示
            prompt = self._build_task_prompt(task)

            # 执行任务
            if self.agent:
                response = await self.agent.run(prompt)
                result_data = response.get("content", response)
            else:
                # 如果qwen-agent不可用，使用现有的Qwen服务
                from src.infrastructure.ai_clients.local_models.qwen_service import QwenService

                qwen_service = QwenService()
                result_data = qwen_service.generate(prompt, self.config.system_prompt)

            execution_time = time.time() - start_time

            # 计算置信度
            confidence = self._calculate_confidence(result_data, task)

            # 更新统计信息
            self.stats["successful_tasks"] += 1
            self._update_avg_execution_time(execution_time)

            return TaskResult(
                task_id=task.task_id,
                agent_name=self.config.agent_name,
                agent_type=self.config.agent_type,
                result=result_data,
                confidence=confidence,
                execution_time=execution_time,
                metadata={
                    "model": self.config.model.value,
                    "temperature": self.config.temperature,
                    "task_type": task.task_type,
                },
            )

        except Exception as e:
            execution_time = time.time() - start_time
            self.stats["failed_tasks"] += 1
            self._update_avg_execution_time(execution_time)

            logger.error(f"Agent {self.config.agent_name} 执行任务失败: {e}")

            return TaskResult(
                task_id=task.task_id,
                agent_name=self.config.agent_name,
                agent_type=self.config.agent_type,
                result=None,
                confidence=0.0,
                execution_time=execution_time,
                error=str(e),
                metadata={"error_type": type(e).__name__},
            )

    def _build_task_prompt(self, task: AnalysisTask) -> str:
        """构建任务提示"""
        prompt = f"""
任务类型: {task.task_type}
任务描述: {task.description}

输入数据:
{json.dumps(task.input_data, indent=2, ensure_ascii=False)}

请根据你的专业能力进行分析，并提供详细的结果。

要求:
1. 分析结果要准确、专业
2. 给出具体的技术细节
3. 如发现安全问题，提供CVSS评分
4. 给出可执行的修复建议
5. 结果要结构化，便于后续处理
"""
        return prompt

    def _calculate_confidence(self, result: Any, task: AnalysisTask) -> float:
        """计算结果置信度"""
        # 简单的置信度计算逻辑
        # 可以根据结果的完整性、关键词匹配等因素计算
        confidence = 0.8  # 默认置信度

        if isinstance(result, str):
            # 检查结果长度
            if len(result) > 100:
                confidence += 0.1

            # 检查关键词
            security_keywords = [
                "漏洞",
                "风险",
                "安全",
                "CVSS",
                "建议",
                "vulnerability",
                "risk",
                "security",
            ]
            keyword_count = sum(
                1 for keyword in security_keywords if keyword.lower() in result.lower()
            )
            confidence += min(keyword_count * 0.02, 0.1)

        return min(confidence, 1.0)

    def _update_avg_execution_time(self, execution_time: float) -> None:
        """更新平均执行时间"""
        total_tasks = self.stats["total_tasks"]
        if total_tasks == 1:
            self.stats["avg_execution_time"] = execution_time
        else:
            # 使用移动平均
            alpha = 0.1
            self.stats["avg_execution_time"] = (1 - alpha) * self.stats[
                "avg_execution_time"
            ] + alpha * execution_time

    def get_capabilities(self) -> List[str]:
        """获取Agent能力列表"""
        return self.config.capabilities

    def can_handle_task(self, task: AnalysisTask) -> bool:
        """检查是否能处理指定任务"""
        # 检查能力匹配
        agent_capabilities = set(self.get_capabilities())
        required_capabilities = set(task.required_capabilities)

        # 至少需要匹配一个必需能力
        return bool(agent_capabilities.intersection(required_capabilities))

    def get_load_score(self) -> float:
        """获取负载评分（0-1，越高表示负载越重）"""
        # 简单的负载评估
        if self.stats["total_tasks"] == 0:
            return 0.0

        # 基于成功率和平均执行时间计算负载
        success_rate = self.stats["successful_tasks"] / self.stats["total_tasks"]
        time_factor = min(self.stats["avg_execution_time"] / 60.0, 1.0)  # 标准化到分钟

        # 负载 = (1 - 成功率) + 时间因子
        load_score = (1 - success_rate) + time_factor
        return min(load_score, 1.0)


class QwenMultiAgentManager:
    """Qwen多智能体管理器"""

    def __init__(self, config: Optional[QwenMultiAgentConfig] = None) -> None:
        """
        初始化多智能体管理器

        Args:
            config: 多智能体配置
        """
        self.config = config or QwenMultiAgentConfig()
        self.agents: Dict[str, QwenAgentInstance] = {}
        self.task_queue: List[AnalysisTask] = []
        self.completed_tasks: List[TaskResult] = []
        self.executor = ThreadPoolExecutor(max_workers=self.config.max_concurrent_agents)

        # 性能监控
        self.stats = {
            "total_tasks_processed": 0,
            "total_execution_time": 0.0,
            "agent_utilization": {},
            "task_type_distribution": {},
        }

        # 初始化默认Agent
        self._initialize_default_agents()

    def _initialize_default_agents(self) -> None:
        """初始化默认的智能体"""
        try:
            for agent_config in qwen_config_manager.get_all_agents().values():
                self.add_agent(agent_config)
            logger.info(f"初始化了 {len(self.agents)} 个智能体")
        except Exception as e:
            logger.error(f"初始化智能体失败: {e}")

    def add_agent(self, config: QwenAgentConfig) -> None:
        """添加智能体"""
        try:
            agent_instance = QwenAgentInstance(config)
            self.agents[config.agent_name] = agent_instance
            self.stats["agent_utilization"][config.agent_name] = 0
            logger.info(f"添加智能体: {config.agent_name}")
        except Exception as e:
            logger.error(f"添加智能体失败: {e}")

    def remove_agent(self, agent_name: str) -> None:
        """移除智能体"""
        if agent_name in self.agents:
            del self.agents[agent_name]
            if agent_name in self.stats["agent_utilization"]:
                del self.stats["agent_utilization"][agent_name]
            logger.info(f"移除智能体: {agent_name}")

    def get_suitable_agents(self, task: AnalysisTask) -> List[QwenAgentInstance]:
        """获取适合处理任务的智能体"""
        suitable_agents = []

        for agent in self.agents.values():
            if agent.can_handle_task(task):
                suitable_agents.append(agent)

        # 根据配置的任务分配策略排序
        if self.config.task_allocation_strategy == "capability_based":
            # 按能力匹配度排序
            suitable_agents.sort(
                key=lambda a: len(
                    set(a.get_capabilities()).intersection(task.required_capabilities)
                ),
                reverse=True,
            )
        elif self.config.task_allocation_strategy == "load_balanced":
            # 按负载排序
            suitable_agents.sort(key=lambda a: a.get_load_score())
        elif self.config.task_allocation_strategy == "priority_based":
            # 按协作优先级排序
            suitable_agents.sort(key=lambda a: a.config.collaboration_priority)

        return suitable_agents

    async def process_task(self, task: AnalysisTask) -> List[TaskResult]:
        """
        处理分析任务

        Args:
            task: 分析任务

        Returns:
            任务结果列表
        """
        start_time = time.time()
        self.stats["total_tasks_processed"] += 1

        # 更新任务类型分布统计
        task_type = task.task_type
        self.stats["task_type_distribution"][task_type] = (
            self.stats["task_type_distribution"].get(task_type, 0) + 1
        )

        # 获取适合的智能体
        suitable_agents = self.get_suitable_agents(task)

        if not suitable_agents:
            logger.warning(f"没有找到适合处理任务的智能体: {task.task_id}")
            return []

        # 根据协作模式处理任务
        if self.config.coordination_mode == "hierarchical":
            results = await self._process_hierarchical(task, suitable_agents)
        elif self.config.coordination_mode == "peer_to_peer":
            results = await self._process_peer_to_peer(task, suitable_agents)
        else:  # hybrid
            results = await self._process_hybrid(task, suitable_agents)

        # 更新统计信息
        execution_time = time.time() - start_time
        self.stats["total_execution_time"] += execution_time

        for result in results:
            agent_name = result.agent_name
            if agent_name in self.stats["agent_utilization"]:
                self.stats["agent_utilization"][agent_name] += 1

        self.completed_tasks.extend(results)
        return results

    async def _process_hierarchical(
        self, task: AnalysisTask, agents: List[QwenAgentInstance]
    ) -> List[TaskResult]:
        """分层处理模式"""
        # 选择最适合的主要智能体
        primary_agent = agents[0]

        # 主要智能体处理任务
        result = await primary_agent.execute_task(task)

        # 如果置信度低于阈值，调用备用智能体
        if result.confidence < self.config.confidence_threshold and len(agents) > 1:
            backup_agent = agents[1]
            backup_result = await backup_agent.execute_task(task)
            return [result, backup_result]

        return [result]

    async def _process_peer_to_peer(
        self, task: AnalysisTask, agents: List[QwenAgentInstance]
    ) -> List[TaskResult]:
        """对等处理模式"""
        # 并行执行多个智能体
        max_agents = min(len(agents), 3)  # 限制并发数量

        tasks_coroutines = [agents[i].execute_task(task) for i in range(max_agents)]

        results = await asyncio.gather(*tasks_coroutines, return_exceptions=True)

        # 过滤异常结果
        valid_results = [
            result for result in results if isinstance(result, TaskResult) and result.error is None
        ]

        return valid_results

    async def _process_hybrid(
        self, task: AnalysisTask, agents: List[QwenAgentInstance]
    ) -> List[TaskResult]:
        """混合处理模式"""
        # 先用主要智能体处理
        primary_result = await agents[0].execute_task(task)
        results = [primary_result]

        # 如果是关键任务或者置信度较低，使用对等模式验证
        if (
            task.priority >= 2 or primary_result.confidence < self.config.confidence_threshold
        ) and len(agents) > 1:
            verification_task = AnalysisTask(
                task_id=f"{task.task_id}_verification",
                task_type=f"{task.task_type}_verification",
                description=f"验证和补充分析: {task.description}",
                input_data={
                    "original_task": task.input_data,
                    "primary_result": primary_result.result,
                },
                required_capabilities=task.required_capabilities,
                priority=task.priority,
            )

            verification_agent = agents[1] if len(agents) > 1 else agents[0]
            verification_result = await verification_agent.execute_task(verification_task)
            results.append(verification_result)

        return results

    def aggregate_results(self, results: List[TaskResult]) -> TaskResult:
        """聚合多个智能体的结果"""
        if not results:
            raise ValueError("结果列表不能为空")

        if len(results) == 1:
            return results[0]

        # 根据聚合方法处理
        if self.config.result_aggregation_method == "weighted_voting":
            return self._weighted_voting_aggregation(results)
        if self.config.result_aggregation_method == "consensus":
            return self._consensus_aggregation(results)
        # best_result
        return self._best_result_aggregation(results)

    def _weighted_voting_aggregation(self, results: List[TaskResult]) -> TaskResult:
        """加权投票聚合"""
        # 按置信度加权
        total_weight = sum(result.confidence for result in results)

        if total_weight == 0:
            return results[0]  # 回退到第一个结果

        # 选择置信度最高的结果作为基础
        best_result = max(results, key=lambda r: r.confidence)

        # 计算聚合置信度
        aggregated_confidence = total_weight / len(results)

        # 创建聚合结果
        aggregated_result = TaskResult(
            task_id=best_result.task_id,
            agent_name="MultiAgent",
            agent_type=QwenAgentType.COORDINATOR,
            result={
                "primary_result": best_result.result,
                "supporting_results": [r.result for r in results if r != best_result],
                "agent_contributions": [
                    {"agent": r.agent_name, "confidence": r.confidence, "result": r.result}
                    for r in results
                ],
            },
            confidence=aggregated_confidence,
            execution_time=max(r.execution_time for r in results),
            metadata={
                "aggregation_method": "weighted_voting",
                "total_agents": len(results),
                "individual_confidences": [r.confidence for r in results],
            },
        )

        return aggregated_result

    def _consensus_aggregation(self, results: List[TaskResult]) -> TaskResult:
        """共识聚合"""
        # 简单的共识：选择大多数智能体一致的结果
        # 这里需要更复杂的实现来比较结果相似性
        return self._best_result_aggregation(results)

    def _best_result_aggregation(self, results: List[TaskResult]) -> TaskResult:
        """最佳结果聚合"""
        # 选择置信度最高且没有错误的结果
        valid_results = [r for r in results if r.error is None]

        if not valid_results:
            return results[0]  # 回退到第一个结果

        return max(valid_results, key=lambda r: r.confidence)

    def get_agent_stats(self) -> Dict[str, Any]:
        """获取智能体统计信息"""
        return {
            "total_agents": len(self.agents),
            "agent_details": {
                name: {
                    "type": agent.config.agent_type.value,
                    "stats": agent.stats,
                    "capabilities": agent.get_capabilities(),
                    "load_score": agent.get_load_score(),
                }
                for name, agent in self.agents.items()
            },
            "system_stats": self.stats,
        }

    def get_performance_report(self) -> Dict[str, Any]:
        """获取性能报告"""
        if self.stats["total_tasks_processed"] == 0:
            return {"message": "尚未处理任何任务"}

        avg_execution_time = (
            self.stats["total_execution_time"] / self.stats["total_tasks_processed"]
        )

        # 计算最活跃的智能体
        most_active_agent = max(
            self.stats["agent_utilization"].items(), key=lambda x: x[1], default=("无", 0)
        )

        return {
            "总处理任务数": self.stats["total_tasks_processed"],
            "平均执行时间": f"{avg_execution_time:.2f}秒",
            "最活跃智能体": f"{most_active_agent[0]} ({most_active_agent[1]}个任务)",
            "任务类型分布": self.stats["task_type_distribution"],
            "智能体利用率": self.stats["agent_utilization"],
        }


# 创建全局多智能体管理器实例
qwen_multi_agent_manager = QwenMultiAgentManager()
