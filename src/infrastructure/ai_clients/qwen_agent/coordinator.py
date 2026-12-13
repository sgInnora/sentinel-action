#!/usr/bin/env python3
"""
多智能体协作调度器
----------------

管理和协调多个Qwen智能体的协作，实现任务智能分配、结果聚合和质量控制。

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
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

from .agents.apk_analyzer_agent import APKAnalysisResult, APKAnalyzerAgent
from .agents.binary_analyzer_agent import BinaryAnalysisResult, BinaryAnalyzerAgent
from .config import QwenAgentType, QwenMultiAgentConfig, qwen_config_manager
from .manager import AnalysisTask, QwenMultiAgentManager, TaskResult


# 配置日志
logger = logging.getLogger(__name__)


class TaskPriority(Enum):
    """任务优先级"""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class CoordinationStrategy(Enum):
    """协调策略"""

    SEQUENTIAL = "sequential"  # 顺序执行
    PARALLEL = "parallel"  # 并行执行
    HIERARCHICAL = "hierarchical"  # 分层执行
    CONSENSUS = "consensus"  # 共识执行


@dataclass
class MultiAgentTask:
    """多智能体任务"""

    task_id: str
    task_type: str
    description: str
    file_path: str
    analysis_level: str = "comprehensive"
    priority: TaskPriority = TaskPriority.MEDIUM
    strategy: CoordinationStrategy = CoordinationStrategy.HIERARCHICAL
    required_agents: List[QwenAgentType] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    timeout: int = 300  # 5分钟超时

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "task_id": self.task_id,
            "task_type": self.task_type,
            "description": self.description,
            "file_path": self.file_path,
            "analysis_level": self.analysis_level,
            "priority": self.priority.value,
            "strategy": self.strategy.value,
            "required_agents": [agent.value for agent in self.required_agents],
            "metadata": self.metadata,
            "timeout": self.timeout,
        }


@dataclass
class CoordinationResult:
    """协调结果"""

    task_id: str
    success: bool
    results: Dict[str, Any]
    agent_results: List[Any]
    coordination_strategy: CoordinationStrategy
    execution_time: float
    quality_score: float
    confidence: float
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class QwenAgentCoordinator:
    """Qwen智能体协调器"""

    def __init__(self, config: Optional[QwenMultiAgentConfig] = None) -> None:
        """
        初始化协调器

        Args:
            config: 多智能体配置
        """
        self.config = config or QwenMultiAgentConfig()

        # 初始化专业智能体
        self.agents = {
            QwenAgentType.APK_ANALYZER: APKAnalyzerAgent(),
            QwenAgentType.BINARY_ANALYZER: BinaryAnalyzerAgent(),
        }

        # 任务队列和执行状态
        self.task_queue: List[MultiAgentTask] = []
        self.active_tasks: Dict[str, MultiAgentTask] = {}
        self.completed_tasks: List[CoordinationResult] = []

        # 性能监控
        self.stats = {
            "total_tasks": 0,
            "successful_tasks": 0,
            "failed_tasks": 0,
            "avg_execution_time": 0.0,
            "agent_utilization": {agent_type.value: 0 for agent_type in QwenAgentType},
            "strategy_performance": {
                strategy.value: {"count": 0, "avg_time": 0.0} for strategy in CoordinationStrategy
            },
            "quality_scores": [],
        }

        # 线程池
        self.executor = ThreadPoolExecutor(max_workers=self.config.max_concurrent_agents)

        logger.info("Qwen智能体协调器初始化完成")

    async def submit_task(self, task: MultiAgentTask) -> str:
        """
        提交任务

        Args:
            task: 多智能体任务

        Returns:
            任务ID
        """
        # 验证任务
        if not self._validate_task(task):
            raise ValueError(f"无效任务: {task.task_id}")

        # 添加到队列
        self.task_queue.append(task)
        logger.info(f"任务已提交: {task.task_id} ({task.task_type})")

        return task.task_id

    async def execute_task(self, task: MultiAgentTask) -> CoordinationResult:
        """
        执行单个任务

        Args:
            task: 多智能体任务

        Returns:
            协调结果
        """
        start_time = time.time()
        self.stats["total_tasks"] += 1
        self.active_tasks[task.task_id] = task

        try:
            logger.info(f"开始执行任务: {task.task_id} (策略: {task.strategy.value})")

            # 根据协调策略执行
            if task.strategy == CoordinationStrategy.SEQUENTIAL:
                result = await self._execute_sequential(task)
            elif task.strategy == CoordinationStrategy.PARALLEL:
                result = await self._execute_parallel(task)
            elif task.strategy == CoordinationStrategy.HIERARCHICAL:
                result = await self._execute_hierarchical(task)
            elif task.strategy == CoordinationStrategy.CONSENSUS:
                result = await self._execute_consensus(task)
            else:
                raise ValueError(f"不支持的协调策略: {task.strategy}")

            execution_time = time.time() - start_time

            # 计算质量评分
            quality_score = self._calculate_quality_score(result)

            # 创建协调结果
            coordination_result = CoordinationResult(
                task_id=task.task_id,
                success=True,
                results=result,
                agent_results=result.get("agent_results", []),
                coordination_strategy=task.strategy,
                execution_time=execution_time,
                quality_score=quality_score,
                confidence=self._calculate_confidence(result),
                metadata={
                    "strategy": task.strategy.value,
                    "agents_used": [str(agent_type) for agent_type in task.required_agents],
                    "file_type": self._detect_file_type(task.file_path),
                },
            )

            # 更新统计信息
            self.stats["successful_tasks"] += 1
            self._update_stats(task, coordination_result)

            self.completed_tasks.append(coordination_result)
            logger.info(f"任务执行成功: {task.task_id} (耗时: {execution_time:.2f}s)")

            return coordination_result

        except Exception as e:
            execution_time = time.time() - start_time
            self.stats["failed_tasks"] += 1

            logger.error(f"任务执行失败: {task.task_id} - {e}")

            error_result = CoordinationResult(
                task_id=task.task_id,
                success=False,
                results={},
                agent_results=[],
                coordination_strategy=task.strategy,
                execution_time=execution_time,
                quality_score=0.0,
                confidence=0.0,
                error=str(e),
            )

            self.completed_tasks.append(error_result)
            return error_result

        finally:
            # 清理活跃任务
            if task.task_id in self.active_tasks:
                del self.active_tasks[task.task_id]

    async def _execute_sequential(self, task: MultiAgentTask) -> Dict[str, Any]:
        """顺序执行策略"""
        results = {"strategy": "sequential", "agent_results": [], "analysis_summary": {}}

        # 确定执行顺序
        agent_order = self._determine_agent_order(task)

        for agent_type in agent_order:
            if agent_type in self.agents:
                agent = self.agents[agent_type]

                try:
                    if agent_type == QwenAgentType.APK_ANALYZER:
                        agent_result = await agent.analyze_apk(task.file_path, task.analysis_level)
                    elif agent_type == QwenAgentType.BINARY_ANALYZER:
                        agent_result = await agent.analyze_binary(
                            task.file_path, task.analysis_level
                        )
                    else:
                        continue

                    results["agent_results"].append(
                        {
                            "agent_type": agent_type.value,
                            "result": agent_result,
                            "execution_order": len(results["agent_results"]) + 1,
                        }
                    )

                    # 更新智能体利用率
                    self.stats["agent_utilization"][agent_type.value] += 1

                except Exception as e:
                    logger.error(f"智能体 {agent_type.value} 执行失败: {e}")
                    results["agent_results"].append(
                        {
                            "agent_type": agent_type.value,
                            "error": str(e),
                            "execution_order": len(results["agent_results"]) + 1,
                        }
                    )

        # 生成分析摘要
        results["analysis_summary"] = self._generate_analysis_summary(results["agent_results"])

        return results

    async def _execute_parallel(self, task: MultiAgentTask) -> Dict[str, Any]:
        """并行执行策略"""
        results = {"strategy": "parallel", "agent_results": [], "analysis_summary": {}}

        # 创建并行任务
        agent_tasks = []
        for agent_type in task.required_agents:
            if agent_type in self.agents:
                agent = self.agents[agent_type]

                if agent_type == QwenAgentType.APK_ANALYZER:
                    agent_task = agent.analyze_apk(task.file_path, task.analysis_level)
                elif agent_type == QwenAgentType.BINARY_ANALYZER:
                    agent_task = agent.analyze_binary(task.file_path, task.analysis_level)
                else:
                    continue

                agent_tasks.append((agent_type, agent_task))

        # 并行执行
        if agent_tasks:
            try:
                # 使用asyncio.gather并行执行
                parallel_results = await asyncio.gather(
                    *[task[1] for task in agent_tasks], return_exceptions=True
                )

                # 处理结果
                for i, (agent_type, _) in enumerate(agent_tasks):
                    agent_result = parallel_results[i]

                    if isinstance(agent_result, Exception):
                        results["agent_results"].append(
                            {
                                "agent_type": agent_type.value,
                                "error": str(agent_result),
                                "execution_order": i + 1,
                            }
                        )
                    else:
                        results["agent_results"].append(
                            {
                                "agent_type": agent_type.value,
                                "result": agent_result,
                                "execution_order": i + 1,
                            }
                        )

                        # 更新智能体利用率
                        self.stats["agent_utilization"][agent_type.value] += 1

            except Exception as e:
                logger.error(f"并行执行失败: {e}")
                raise

        # 生成分析摘要
        results["analysis_summary"] = self._generate_analysis_summary(results["agent_results"])

        return results

    async def _execute_hierarchical(self, task: MultiAgentTask) -> Dict[str, Any]:
        """分层执行策略"""
        results = {
            "strategy": "hierarchical",
            "agent_results": [],
            "analysis_summary": {},
            "coordination_flow": [],
        }

        # 第一层：主要分析智能体
        primary_agents = self._get_primary_agents(task)

        # 并行执行主要分析
        primary_tasks = []
        for agent_type in primary_agents:
            if agent_type in self.agents:
                agent = self.agents[agent_type]

                if agent_type == QwenAgentType.APK_ANALYZER:
                    agent_task = agent.analyze_apk(task.file_path, task.analysis_level)
                elif agent_type == QwenAgentType.BINARY_ANALYZER:
                    agent_task = agent.analyze_binary(task.file_path, task.analysis_level)
                else:
                    continue

                primary_tasks.append((agent_type, agent_task))

        # 执行主要分析
        if primary_tasks:
            primary_results = await asyncio.gather(
                *[task[1] for task in primary_tasks], return_exceptions=True
            )

            for i, (agent_type, _) in enumerate(primary_tasks):
                agent_result = primary_results[i]

                if not isinstance(agent_result, Exception):
                    results["agent_results"].append(
                        {
                            "agent_type": agent_type.value,
                            "result": agent_result,
                            "layer": "primary",
                            "execution_order": i + 1,
                        }
                    )

                    self.stats["agent_utilization"][agent_type.value] += 1
                    results["coordination_flow"].append(f"主要分析: {agent_type.value}")

        # 第二层：基于主要分析结果决定是否需要额外分析
        if self._needs_secondary_analysis(results["agent_results"]):
            secondary_agents = self._get_secondary_agents(task, results["agent_results"])

            for agent_type in secondary_agents:
                if agent_type in self.agents and agent_type not in primary_agents:
                    agent = self.agents[agent_type]

                    try:
                        if agent_type == QwenAgentType.APK_ANALYZER:
                            agent_result = await agent.analyze_apk(task.file_path, "deep")
                        elif agent_type == QwenAgentType.BINARY_ANALYZER:
                            agent_result = await agent.analyze_binary(task.file_path, "deep")
                        else:
                            continue

                        results["agent_results"].append(
                            {
                                "agent_type": agent_type.value,
                                "result": agent_result,
                                "layer": "secondary",
                                "execution_order": len(results["agent_results"]) + 1,
                            }
                        )

                        self.stats["agent_utilization"][agent_type.value] += 1
                        results["coordination_flow"].append(f"辅助分析: {agent_type.value}")

                    except Exception as e:
                        logger.error(f"辅助智能体 {agent_type.value} 执行失败: {e}")

        # 生成分析摘要
        results["analysis_summary"] = self._generate_analysis_summary(results["agent_results"])

        return results

    async def _execute_consensus(self, task: MultiAgentTask) -> Dict[str, Any]:
        """共识执行策略"""
        results = {
            "strategy": "consensus",
            "agent_results": [],
            "consensus_analysis": {},
            "confidence_distribution": {},
        }

        # 并行执行所有相关智能体
        agent_tasks = []
        for agent_type in task.required_agents:
            if agent_type in self.agents:
                agent = self.agents[agent_type]

                if agent_type == QwenAgentType.APK_ANALYZER:
                    agent_task = agent.analyze_apk(task.file_path, task.analysis_level)
                elif agent_type == QwenAgentType.BINARY_ANALYZER:
                    agent_task = agent.analyze_binary(task.file_path, task.analysis_level)
                else:
                    continue

                agent_tasks.append((agent_type, agent_task))

        # 并行执行
        if agent_tasks:
            parallel_results = await asyncio.gather(
                *[task[1] for task in agent_tasks], return_exceptions=True
            )

            # 收集有效结果
            valid_results = []
            for i, (agent_type, _) in enumerate(agent_tasks):
                agent_result = parallel_results[i]

                if not isinstance(agent_result, Exception):
                    results["agent_results"].append(
                        {
                            "agent_type": agent_type.value,
                            "result": agent_result,
                            "execution_order": i + 1,
                        }
                    )
                    valid_results.append((agent_type, agent_result))

                    self.stats["agent_utilization"][agent_type.value] += 1

            # 计算共识
            if len(valid_results) >= 2:
                results["consensus_analysis"] = self._calculate_consensus(valid_results)
                results["confidence_distribution"] = self._analyze_confidence_distribution(
                    valid_results
                )

        # 生成分析摘要
        results["analysis_summary"] = self._generate_analysis_summary(results["agent_results"])

        return results

    def _validate_task(self, task: MultiAgentTask) -> bool:
        """验证任务"""
        # 检查文件是否存在
        import os

        if not os.path.exists(task.file_path):
            logger.error(f"文件不存在: {task.file_path}")
            return False

        # 检查所需智能体是否可用
        for agent_type in task.required_agents:
            if agent_type not in self.agents:
                logger.error(f"智能体不可用: {agent_type}")
                return False

        return True

    def _determine_agent_order(self, task: MultiAgentTask) -> List[QwenAgentType]:
        """确定智能体执行顺序"""
        file_type = self._detect_file_type(task.file_path)

        # 根据文件类型确定优先级
        if file_type == "apk":
            return [QwenAgentType.APK_ANALYZER, QwenAgentType.BINARY_ANALYZER]
        if file_type in ["elf", "pe", "binary"]:
            return [QwenAgentType.BINARY_ANALYZER, QwenAgentType.APK_ANALYZER]
        return task.required_agents

    def _get_primary_agents(self, task: MultiAgentTask) -> List[QwenAgentType]:
        """获取主要分析智能体"""
        file_type = self._detect_file_type(task.file_path)

        if file_type == "apk":
            return [QwenAgentType.APK_ANALYZER]
        if file_type in ["elf", "pe", "binary"]:
            return [QwenAgentType.BINARY_ANALYZER]
        return task.required_agents[:1]  # 默认选择第一个

    def _get_secondary_agents(
        self, task: MultiAgentTask, primary_results: List[Dict]
    ) -> List[QwenAgentType]:
        """获取辅助分析智能体"""
        secondary_agents = []

        # 基于主要分析结果决定是否需要辅助分析
        for result in primary_results:
            if result.get("result") and hasattr(result["result"], "results"):
                analysis_data = result["result"].results

                # 如果检测到复杂问题，可能需要更多智能体参与
                if self._has_complex_issues(analysis_data):
                    # 添加其他可用的智能体
                    for agent_type in task.required_agents:
                        if agent_type not in [
                            QwenAgentType(r["agent_type"]) for r in primary_results
                        ]:
                            secondary_agents.append(agent_type)

        return secondary_agents

    def _needs_secondary_analysis(self, primary_results: List[Dict]) -> bool:
        """判断是否需要辅助分析"""
        for result in primary_results:
            if result.get("result") and hasattr(result["result"], "results"):
                analysis_data = result["result"].results

                # 检查是否有高风险发现
                security_assessment = analysis_data.get("security_assessment", {})
                if security_assessment.get("overall_risk") in ["高", "中"]:
                    return True

                # 检查是否有复杂问题
                if self._has_complex_issues(analysis_data):
                    return True

        return False

    def _has_complex_issues(self, analysis_data: Dict[str, Any]) -> bool:
        """检查是否有复杂问题"""
        # 检查安全问题数量
        security_issues = analysis_data.get("security_assessment", {}).get("critical_issues", [])
        if len(security_issues) >= 3:
            return True

        # 检查风险评分
        risk_score = analysis_data.get("security_assessment", {}).get("risk_score", 0)
        if risk_score >= 60:
            return True

        return False

    def _calculate_consensus(
        self, agent_results: List[Tuple[QwenAgentType, Any]]
    ) -> Dict[str, Any]:
        """计算智能体间的共识"""
        consensus = {
            "agreement_level": 0.0,
            "common_findings": [],
            "conflicting_findings": [],
            "confidence_weighted_result": {},
        }

        try:
            # 提取所有智能体的风险评估
            risk_assessments = []
            for agent_type, result in agent_results:
                if hasattr(result, "results") and "security_assessment" in result.results:
                    assessment = result.results["security_assessment"]
                    risk_assessments.append(
                        {
                            "agent": agent_type.value,
                            "risk_score": assessment.get("risk_score", 0),
                            "overall_risk": assessment.get("overall_risk", "低"),
                            "critical_issues": assessment.get("critical_issues", []),
                        }
                    )

            if len(risk_assessments) >= 2:
                # 计算风险评分一致性
                risk_scores = [r["risk_score"] for r in risk_assessments]
                score_variance = sum(
                    (s - sum(risk_scores) / len(risk_scores)) ** 2 for s in risk_scores
                ) / len(risk_scores)

                # 一致性评分（方差越小，一致性越高）
                consensus["agreement_level"] = max(0, 1 - score_variance / 100)

                # 加权平均风险评分
                avg_risk_score = sum(risk_scores) / len(risk_scores)
                consensus["confidence_weighted_result"]["risk_score"] = avg_risk_score

                # 确定共同发现
                all_issues = []
                for assessment in risk_assessments:
                    for issue in assessment["critical_issues"]:
                        all_issues.append(issue.get("type", "未知"))

                # 统计问题出现频次
                from collections import Counter

                issue_counts = Counter(all_issues)

                # 至少被两个智能体发现的问题认为是共同发现
                consensus["common_findings"] = [
                    issue for issue, count in issue_counts.items() if count >= 2
                ]

                # 只被一个智能体发现的问题认为是冲突发现
                consensus["conflicting_findings"] = [
                    issue for issue, count in issue_counts.items() if count == 1
                ]

        except Exception as e:
            logger.error(f"计算共识失败: {e}")
            consensus["error"] = str(e)

        return consensus

    def _analyze_confidence_distribution(
        self, agent_results: List[Tuple[QwenAgentType, Any]]
    ) -> Dict[str, Any]:
        """分析置信度分布"""
        distribution = {
            "individual_confidences": {},
            "average_confidence": 0.0,
            "confidence_variance": 0.0,
            "reliability_score": 0.0,
        }

        try:
            confidences = []
            for agent_type, result in agent_results:
                # 这里需要根据实际结果结构提取置信度
                confidence = 0.8  # 默认置信度

                if hasattr(result, "results"):
                    # 从AI增强分析中提取置信度
                    ai_analysis = result.results.get("ai_enhanced_analysis", {})
                    if isinstance(ai_analysis, dict):
                        confidence = ai_analysis.get("confidence", 0.8)

                distribution["individual_confidences"][agent_type.value] = confidence
                confidences.append(confidence)

            if confidences:
                distribution["average_confidence"] = sum(confidences) / len(confidences)
                variance = sum(
                    (c - distribution["average_confidence"]) ** 2 for c in confidences
                ) / len(confidences)
                distribution["confidence_variance"] = variance

                # 可靠性评分（平均置信度高且方差小表示可靠性高）
                distribution["reliability_score"] = distribution["average_confidence"] * (
                    1 - variance
                )

        except Exception as e:
            logger.error(f"分析置信度分布失败: {e}")
            distribution["error"] = str(e)

        return distribution

    def _detect_file_type(self, file_path: str) -> str:
        """检测文件类型"""
        try:
            import os

            _, ext = os.path.splitext(file_path.lower())

            if ext == ".apk":
                return "apk"
            if ext in [".elf", ".so"]:
                return "elf"
            if ext in [".exe", ".dll"]:
                return "pe"
            # 使用file命令检测
            import subprocess

            result = subprocess.run(
                ["file", "-b", file_path], capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                file_type = result.stdout.lower()
                if "elf" in file_type:
                    return "elf"
                if "pe32" in file_type or "pe++" in file_type:
                    return "pe"
                if "zip" in file_type and file_path.endswith(".apk"):
                    return "apk"

            return "binary"
        except Exception:
            return "unknown"

    def _generate_analysis_summary(self, agent_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """生成分析摘要"""
        summary = {
            "total_agents": len(agent_results),
            "successful_analyses": 0,
            "failed_analyses": 0,
            "overall_risk_assessment": {},
            "key_findings": [],
            "recommendations": [],
        }

        try:
            all_risk_scores = []
            all_critical_issues = []
            all_recommendations = []

            for agent_result in agent_results:
                if "error" in agent_result:
                    summary["failed_analyses"] += 1
                    continue

                summary["successful_analyses"] += 1

                # 提取结果数据
                result = agent_result.get("result")
                if result and hasattr(result, "results"):
                    analysis_data = result.results

                    # 提取安全评估
                    security_assessment = analysis_data.get("security_assessment", {})

                    risk_score = security_assessment.get("risk_score", 0)
                    if risk_score > 0:
                        all_risk_scores.append(risk_score)

                    critical_issues = security_assessment.get("critical_issues", [])
                    all_critical_issues.extend(critical_issues)

                    recommendations = security_assessment.get("recommendations", [])
                    all_recommendations.extend(recommendations)

            # 综合评估
            if all_risk_scores:
                avg_risk_score = sum(all_risk_scores) / len(all_risk_scores)
                max_risk_score = max(all_risk_scores)

                summary["overall_risk_assessment"] = {
                    "average_risk_score": avg_risk_score,
                    "maximum_risk_score": max_risk_score,
                    "risk_level": (
                        "高" if max_risk_score >= 70 else "中" if max_risk_score >= 40 else "低"
                    ),
                }

            # 去重关键发现
            unique_issues = {}
            for issue in all_critical_issues:
                issue_type = issue.get("type", "未知")
                if issue_type not in unique_issues:
                    unique_issues[issue_type] = issue

            summary["key_findings"] = list(unique_issues.values())

            # 去重建议
            unique_recommendations = list(set(all_recommendations))
            summary["recommendations"] = unique_recommendations[:5]  # 最多5个建议

        except Exception as e:
            logger.error(f"生成分析摘要失败: {e}")
            summary["error"] = str(e)

        return summary

    def _calculate_quality_score(self, results: Dict[str, Any]) -> float:
        """计算质量评分"""
        try:
            quality_factors = []

            # 成功率因子
            agent_results = results.get("agent_results", [])
            if agent_results:
                success_count = len([r for r in agent_results if "error" not in r])
                success_rate = success_count / len(agent_results)
                quality_factors.append(success_rate * 0.3)

            # 分析深度因子
            analysis_summary = results.get("analysis_summary", {})
            successful_analyses = analysis_summary.get("successful_analyses", 0)
            if successful_analyses > 0:
                depth_factor = min(successful_analyses / 2, 1.0)  # 最多2个智能体参与
                quality_factors.append(depth_factor * 0.3)

            # 置信度因子
            if "confidence_distribution" in results:
                avg_confidence = results["confidence_distribution"].get("average_confidence", 0.0)
                quality_factors.append(avg_confidence * 0.2)

            # 共识因子
            if "consensus_analysis" in results:
                agreement_level = results["consensus_analysis"].get("agreement_level", 0.0)
                quality_factors.append(agreement_level * 0.2)

            # 默认基础质量
            quality_factors.append(0.5)

            return min(sum(quality_factors), 1.0)

        except Exception as e:
            logger.error(f"计算质量评分失败: {e}")
            return 0.5

    def _calculate_confidence(self, results: Dict[str, Any]) -> float:
        """计算整体置信度"""
        try:
            if "confidence_distribution" in results:
                return results["confidence_distribution"].get("average_confidence", 0.8)

            # 基于成功率计算置信度
            agent_results = results.get("agent_results", [])
            if agent_results:
                success_count = len([r for r in agent_results if "error" not in r])
                return success_count / len(agent_results)

            return 0.8  # 默认置信度

        except Exception as e:
            logger.error(f"计算置信度失败: {e}")
            return 0.5

    def _update_stats(self, task: MultiAgentTask, result: CoordinationResult) -> None:
        """更新统计信息"""
        # 更新平均执行时间
        if self.stats["total_tasks"] == 1:
            self.stats["avg_execution_time"] = result.execution_time
        else:
            alpha = 0.1
            self.stats["avg_execution_time"] = (1 - alpha) * self.stats[
                "avg_execution_time"
            ] + alpha * result.execution_time

        # 更新策略性能
        strategy = task.strategy.value
        strategy_stats = self.stats["strategy_performance"][strategy]
        strategy_stats["count"] += 1

        if strategy_stats["count"] == 1:
            strategy_stats["avg_time"] = result.execution_time
        else:
            alpha = 0.1
            strategy_stats["avg_time"] = (1 - alpha) * strategy_stats[
                "avg_time"
            ] + alpha * result.execution_time

        # 更新质量评分历史
        self.stats["quality_scores"].append(result.quality_score)
        if len(self.stats["quality_scores"]) > 100:  # 保持最近100个评分
            self.stats["quality_scores"] = self.stats["quality_scores"][-100:]

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = self.stats.copy()

        # 计算额外统计信息
        if stats["quality_scores"]:
            stats["average_quality_score"] = sum(stats["quality_scores"]) / len(
                stats["quality_scores"]
            )
        else:
            stats["average_quality_score"] = 0.0

        stats["success_rate"] = stats["successful_tasks"] / max(stats["total_tasks"], 1)

        # 最活跃的智能体
        most_active = max(stats["agent_utilization"].items(), key=lambda x: x[1], default=("无", 0))
        stats["most_active_agent"] = most_active[0]

        # 最高效的策略
        best_strategy = min(
            stats["strategy_performance"].items(),
            key=lambda x: x[1]["avg_time"] if x[1]["count"] > 0 else float("inf"),
            default=("无", {"avg_time": 0}),
        )
        stats["most_efficient_strategy"] = best_strategy[0]

        return stats

    async def process_queue(self) -> None:
        """处理任务队列"""
        while self.task_queue:
            task = self.task_queue.pop(0)
            try:
                await self.execute_task(task)
            except Exception as e:
                logger.error(f"处理队列任务失败: {e}")

    async def batch_analyze(
        self,
        file_paths: List[str],
        analysis_level: str = "comprehensive",
        strategy: CoordinationStrategy = CoordinationStrategy.HIERARCHICAL,
    ) -> List[CoordinationResult]:
        """
        批量分析文件

        Args:
            file_paths: 文件路径列表
            analysis_level: 分析级别
            strategy: 协调策略

        Returns:
            分析结果列表
        """
        results = []

        for file_path in file_paths:
            # 根据文件类型确定所需智能体
            file_type = self._detect_file_type(file_path)
            required_agents = []

            if file_type == "apk":
                required_agents = [QwenAgentType.APK_ANALYZER, QwenAgentType.BINARY_ANALYZER]
            elif file_type in ["elf", "pe", "binary"]:
                required_agents = [QwenAgentType.BINARY_ANALYZER]
            else:
                required_agents = [QwenAgentType.BINARY_ANALYZER]  # 默认使用二进制分析

            # 创建任务
            task = MultiAgentTask(
                task_id=str(uuid.uuid4()),
                task_type=f"{file_type}_analysis",
                description=f"分析文件: {file_path}",
                file_path=file_path,
                analysis_level=analysis_level,
                strategy=strategy,
                required_agents=required_agents,
            )

            # 执行任务
            result = await self.execute_task(task)
            results.append(result)

        return results


# 创建全局协调器实例
qwen_agent_coordinator = QwenAgentCoordinator()
