"""
增强型推理引擎模块

提供增强的知识图谱推理引擎，扩展基础推理引擎的功能，支持复合推理、
多模态推理、查询优化、流式推理和推理链，以便于处理复杂的安全分析任务。
"""

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar, Union

from .cross_domain import CrossDomainConnector, DomainType
from .domain_transfer_enhancement import (
    EnhancedCrossDomainConnector,
    enhance_cross_domain_connector,
)
from .inference_engine import InferenceEngine, InferenceResult
from .relation_inference import RelationInferenceEngine

# 增强型组件导入
from .relation_inference_enhancement import (
    EnhancedRelationInferenceEngine,
    enhance_relation_inference_engine,
)
from .rule_engine import Rule, RuleEngine
from .rule_engine_enhancement import EnhancedRuleEngine, enhance_rule_engine
from .uncertainty import UncertaintyHandler, UncertaintyModel
from .uncertainty_enhancement import EnhancedUncertaintyHandler, enhance_uncertainty_handler


# 配置日志
logger = logging.getLogger(__name__)


class InferenceStrategy(Enum):
    """推理策略类型"""

    PARALLEL = auto()  # 并行推理
    SEQUENTIAL = auto()  # 顺序推理
    ADAPTIVE = auto()  # 自适应推理
    CONFIDENCE_FIRST = auto()  # 优先高置信度
    BREADTH_FIRST = auto()  # 宽度优先
    DEPTH_FIRST = auto()  # 深度优先
    RESOURCE_AWARE = auto()  # 资源感知型


class ReasoningType(Enum):
    """推理类型"""

    RELATION = auto()  # 关系推理
    RULE = auto()  # 规则推理
    CROSS_DOMAIN = auto()  # 跨领域推理
    UNCERTAINTY = auto()  # 不确定性推理
    COMPOSITE = auto()  # 组合推理
    MULTI_MODAL = auto()  # 多模态推理
    META_REASONING = auto()  # 元推理


@dataclass
class InferenceRequest:
    """推理请求类"""

    source_id: str
    reasoning_types: List[ReasoningType]
    strategy: InferenceStrategy = InferenceStrategy.PARALLEL
    params: Dict[str, Any] = field(default_factory=dict)
    priority: int = 0
    timeout: float = 30.0
    max_results: int = 100
    request_id: str = field(default_factory=lambda: f"req-{int(time.time() * 1000)}")


@dataclass
class ReasoningStep:
    """推理步骤"""

    reasoning_type: ReasoningType
    input_data: Any
    output_result: Optional[InferenceResult] = None
    confidence: float = 0.0
    execution_time: float = 0.0
    status: str = "pending"  # pending, running, completed, failed
    error: Optional[str] = None
    step_id: str = field(default_factory=lambda: f"step-{int(time.time() * 1000)}")


class InferenceChain:
    """推理链类"""

    def __init__(self, request: InferenceRequest) -> None:
        """初始化推理链"""
        self.request = request
        self.steps: List[ReasoningStep] = []
        self.start_time = time.time()
        self.end_time: Optional[float] = None
        self.final_results: List[InferenceResult] = []
        self.status = "pending"  # pending, running, completed, failed
        self.chain_id = f"chain-{int(time.time() * 1000)}"

    def add_step(self, step: ReasoningStep) -> None:
        """添加推理步骤"""
        self.steps.append(step)

    def complete(self, results: List[InferenceResult]) -> None:
        """完成推理链"""
        self.end_time = time.time()
        self.final_results = results
        self.status = "completed"

    def fail(self, error: str) -> None:
        """标记推理链失败"""
        self.end_time = time.time()
        self.status = "failed"
        logger.error(f"推理链失败: {error}")

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "chain_id": self.chain_id,
            "request": {
                "source_id": self.request.source_id,
                "reasoning_types": [rt.name for rt in self.request.reasoning_types],
                "strategy": self.request.strategy.name,
                "priority": self.request.priority,
                "request_id": self.request.request_id,
            },
            "steps": [
                {
                    "step_id": step.step_id,
                    "reasoning_type": step.reasoning_type.name,
                    "status": step.status,
                    "confidence": step.confidence,
                    "execution_time": step.execution_time,
                    "error": step.error,
                }
                for step in self.steps
            ],
            "status": self.status,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "execution_time": (self.end_time or time.time()) - self.start_time,
            "result_count": len(self.final_results),
        }


class QueryOptimizationParams:
    """查询优化参数"""

    def __init__(
        self,
        max_depth: int = 3,
        min_confidence: float = 0.5,
        max_results_per_step: int = 50,
        timeout_per_step: float = 5.0,
        relation_types_filter: Optional[List[str]] = None,
        domain_filter: Optional[List[str]] = None,
        include_attributes: bool = True,
        include_evidence: bool = True,
        prioritize_recent: bool = True,
        cache_ttl: int = 3600,  # 1小时
        use_cache: bool = True,
    ):
        """初始化查询优化参数"""
        self.max_depth = max_depth
        self.min_confidence = min_confidence
        self.max_results_per_step = max_results_per_step
        self.timeout_per_step = timeout_per_step
        self.relation_types_filter = relation_types_filter
        self.domain_filter = domain_filter
        self.include_attributes = include_attributes
        self.include_evidence = include_evidence
        self.prioritize_recent = prioritize_recent
        self.cache_ttl = cache_ttl
        self.use_cache = use_cache

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "max_depth": self.max_depth,
            "min_confidence": self.min_confidence,
            "max_results_per_step": self.max_results_per_step,
            "timeout_per_step": self.timeout_per_step,
            "relation_types_filter": self.relation_types_filter,
            "domain_filter": self.domain_filter,
            "include_attributes": self.include_attributes,
            "include_evidence": self.include_evidence,
            "prioritize_recent": self.prioritize_recent,
            "cache_ttl": self.cache_ttl,
            "use_cache": self.use_cache,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "QueryOptimizationParams":
        """从字典创建查询优化参数"""
        return cls(
            max_depth=data.get("max_depth", 3),
            min_confidence=data.get("min_confidence", 0.5),
            max_results_per_step=data.get("max_results_per_step", 50),
            timeout_per_step=data.get("timeout_per_step", 5.0),
            relation_types_filter=data.get("relation_types_filter"),
            domain_filter=data.get("domain_filter"),
            include_attributes=data.get("include_attributes", True),
            include_evidence=data.get("include_evidence", True),
            prioritize_recent=data.get("prioritize_recent", True),
            cache_ttl=data.get("cache_ttl", 3600),
            use_cache=data.get("use_cache", True),
        )


T = TypeVar("T")


class StreamingResultsBuffer[T]:
    """流式结果缓冲区"""

    def __init__(self, buffer_size: int = 20) -> None:
        """初始化流式结果缓冲区"""
        self.buffer_size = buffer_size
        self._buffer: List[T] = []
        self._lock = asyncio.Lock()
        self._event = asyncio.Event()
        self._completed = False

    async def add_result(self, result: T) -> None:
        """添加结果到缓冲区"""
        async with self._lock:
            self._buffer.append(result)
            # 如果缓冲区超过大小限制，移除最早的结果
            if len(self._buffer) > self.buffer_size:
                self._buffer.pop(0)
            self._event.set()

    async def add_results(self, results: List[T]) -> None:
        """批量添加结果"""
        for result in results:
            await self.add_result(result)

    async def get_results(self) -> AsyncIterator[T]:
        """获取流式结果"""
        buffer_index = 0

        while True:
            # 等待新结果或完成标记
            if buffer_index >= len(self._buffer) and not self._completed:
                self._event.clear()
                try:
                    await asyncio.wait_for(self._event.wait(), timeout=60.0)
                except TimeoutError:
                    logger.warning("流式结果获取超时")
                    break

            # 获取新结果
            async with self._lock:
                while buffer_index < len(self._buffer):
                    yield self._buffer[buffer_index]
                    buffer_index += 1

            # 如果已完成且没有更多结果，退出循环
            if self._completed and buffer_index >= len(self._buffer):
                break

    async def complete(self) -> None:
        """标记结束"""
        async with self._lock:
            self._completed = True
            self._event.set()

    async def get_all(self) -> List[T]:
        """获取所有结果"""
        async with self._lock:
            return list(self._buffer)


class EnhancedInferenceEngine:
    """
    增强型推理引擎

    扩展基础推理引擎，提供更加高级的推理能力，如复合推理、
    多模态推理、查询优化和流式推理等。
    """

    def __init__(self, base_engine: InferenceEngine) -> None:
        """
        初始化增强型推理引擎

        Args:
            base_engine: 基础推理引擎实例
        """
        self.base_engine = base_engine

        # 增强基础组件
        self.rule_engine = enhance_rule_engine(base_engine.rule_engine)
        self.relation_inference = enhance_relation_inference_engine(base_engine.relation_inference)
        self.uncertainty_handler = enhance_uncertainty_handler(base_engine.uncertainty_handler)
        self.cross_domain = enhance_cross_domain_connector(base_engine.cross_domain)

        # 推理链记录
        self.inference_chains: Dict[str, InferenceChain] = {}

        # 查询优化参数
        self.default_query_params = QueryOptimizationParams()

        # 缓存控制
        self.cache_enabled = True
        self.cache_ttl = 3600  # 默认缓存1小时
        self.cache_stats = {"hits": 0, "misses": 0}

        # 流式推理结果
        self.streaming_buffers: Dict[str, StreamingResultsBuffer] = {}

        # 元推理规则 - 用于根据推理结果做出决策的规则
        self.meta_reasoning_rules: List[Dict[str, Any]] = []

        logger.info("增强型推理引擎初始化完成")

    async def infer_with_strategy(
        self, request: InferenceRequest
    ) -> Tuple[List[InferenceResult], InferenceChain]:
        """
        使用指定策略进行推理

        根据请求中的推理策略和类型，组合不同的推理方法。

        Args:
            request: 推理请求

        Returns:
            推理结果列表和推理链
        """
        # 创建推理链
        chain = InferenceChain(request)
        self.inference_chains[chain.chain_id] = chain
        chain.status = "running"

        # 确定推理顺序和策略
        execution_plan = self._create_execution_plan(request)

        # 创建请求参数
        params = request.params.copy()
        source_id = request.source_id
        min_confidence = params.get("min_confidence", 0.6)
        max_depth = params.get("max_depth", 2)

        # 执行推理步骤
        all_results = []

        try:
            if request.strategy == InferenceStrategy.PARALLEL:
                # 并行执行所有推理步骤
                tasks = []
                for step_idx, (reasoning_type, step_params) in enumerate(execution_plan):
                    step = ReasoningStep(
                        reasoning_type=reasoning_type,
                        input_data={"source_id": source_id, **step_params},
                    )
                    chain.add_step(step)

                    # 创建异步任务
                    task = asyncio.create_task(self._execute_reasoning_step(step, chain.chain_id))
                    tasks.append(task)

                # 等待所有任务完成
                step_results = await asyncio.gather(*tasks, return_exceptions=True)

                # 收集结果
                for result in step_results:
                    if isinstance(result, Exception):
                        logger.error(f"推理步骤出错: {result}")
                        continue
                    if isinstance(result, list):
                        all_results.extend(result)
                    elif result:
                        all_results.append(result)

            else:  # 顺序执行
                for step_idx, (reasoning_type, step_params) in enumerate(execution_plan):
                    # 使用前一步骤的结果作为输入
                    if step_idx > 0 and all_results:
                        # 将前一步的结果添加到输入中
                        step_params["previous_results"] = all_results

                    step = ReasoningStep(
                        reasoning_type=reasoning_type,
                        input_data={"source_id": source_id, **step_params},
                    )
                    chain.add_step(step)

                    # 执行推理步骤
                    step_results = await self._execute_reasoning_step(step, chain.chain_id)

                    # 收集结果
                    if isinstance(step_results, list):
                        all_results.extend(step_results)
                    elif step_results:
                        all_results.append(step_results)

                    # 如果是自适应策略，根据结果决定是否继续
                    if request.strategy == InferenceStrategy.ADAPTIVE:
                        if not self._should_continue_adaptive(
                            all_results, step, execution_plan[step_idx + 1 :]
                        ):
                            logger.info(
                                f"自适应策略决定停止后续步骤，当前结果数: {len(all_results)}"
                            )
                            break

            # 应用元推理规则（如果有）
            if ReasoningType.META_REASONING in request.reasoning_types:
                meta_results = await self._apply_meta_reasoning(all_results, chain)
                all_results = meta_results

            # 过滤低置信度结果
            filtered_results = [r for r in all_results if r.confidence >= min_confidence]

            # 完成推理链
            chain.complete(filtered_results)

            # 限制结果数量
            if len(filtered_results) > request.max_results:
                # 按置信度排序
                filtered_results.sort(key=lambda r: r.confidence, reverse=True)
                filtered_results = filtered_results[: request.max_results]

            return filtered_results, chain

        except Exception as e:
            logger.error(f"推理过程出错: {e}", exc_info=True)
            chain.fail(str(e))
            return [], chain

    async def _execute_reasoning_step(
        self, step: ReasoningStep, chain_id: str
    ) -> Union[List[InferenceResult], InferenceResult, None]:
        """执行单个推理步骤"""
        start_time = time.time()
        step.status = "running"
        results = None

        try:
            # 根据推理类型选择方法
            source_id = step.input_data.get("source_id")

            if step.reasoning_type == ReasoningType.RELATION:
                # 关系推理
                max_depth = step.input_data.get("max_depth", 2)
                min_confidence = step.input_data.get("min_confidence", 0.6)
                relation_types = step.input_data.get("relation_types")

                results = await self._infer_relations_async(
                    source_id, max_depth, min_confidence, relation_types
                )

            elif step.reasoning_type == ReasoningType.RULE:
                # 规则推理
                rule_types = step.input_data.get("rule_types")
                context = step.input_data.get("context", {})

                results = await self._apply_rules_async(source_id, rule_types, context)

            elif step.reasoning_type == ReasoningType.CROSS_DOMAIN:
                # 跨领域推理
                domains = step.input_data.get("domains")
                max_connections = step.input_data.get("max_connections", 10)

                result = await self._find_cross_domain_connections_async(
                    source_id, domains, max_connections
                )

                results = [result] if result else []

            elif step.reasoning_type == ReasoningType.COMPOSITE:
                # 组合推理 - 同时使用多种方法
                max_depth = step.input_data.get("max_depth", 2)
                min_confidence = step.input_data.get("min_confidence", 0.6)

                # 先获取关系
                relation_results = await self._infer_relations_async(
                    source_id, max_depth, min_confidence
                )

                # 然后应用规则
                rule_results = await self._apply_rules_async(source_id)

                # 合并结果
                results = relation_results + rule_results

                # 添加组合分析
                composite_analysis = self._create_composite_analysis(
                    source_id, relation_results, rule_results
                )
                if composite_analysis:
                    results.append(composite_analysis)

            elif step.reasoning_type == ReasoningType.MULTI_MODAL:
                # 多模态推理 - 使用实体的多种属性
                results = await self._perform_multi_modal_inference(source_id, step.input_data)

            else:
                logger.warning(f"未实现的推理类型: {step.reasoning_type}")
                step.status = "failed"
                step.error = f"未实现的推理类型: {step.reasoning_type}"
                return None

            # 更新步骤信息
            step.status = "completed"
            step.execution_time = time.time() - start_time

            # 计算平均置信度
            if results:
                confidences = [r.confidence for r in results if hasattr(r, "confidence")]
                step.confidence = sum(confidences) / len(confidences) if confidences else 0

            # 将结果添加到流式缓冲区（如果存在）
            if chain_id in self.streaming_buffers:
                buffer = self.streaming_buffers[chain_id]
                if isinstance(results, list):
                    await buffer.add_results(results)
                elif results:
                    await buffer.add_result(results)

            return results

        except Exception as e:
            logger.error(f"执行推理步骤出错: {e}", exc_info=True)
            step.status = "failed"
            step.error = str(e)
            step.execution_time = time.time() - start_time
            return None

    def _create_execution_plan(
        self, request: InferenceRequest
    ) -> List[Tuple[ReasoningType, Dict[str, Any]]]:
        """创建推理执行计划"""
        execution_plan = []

        # 根据策略和类型创建执行计划
        for reasoning_type in request.reasoning_types:
            # 基本参数
            step_params = {}

            # 根据推理类型设置参数
            if reasoning_type == ReasoningType.RELATION:
                step_params = {
                    "max_depth": request.params.get("max_depth", 2),
                    "min_confidence": request.params.get("min_confidence", 0.6),
                    "relation_types": request.params.get("relation_types"),
                }

            elif reasoning_type == ReasoningType.RULE:
                step_params = {
                    "rule_types": request.params.get("rule_types"),
                    "context": request.params.get("context", {}),
                }

            elif reasoning_type == ReasoningType.CROSS_DOMAIN:
                step_params = {
                    "domains": request.params.get("domains"),
                    "max_connections": request.params.get("max_connections", 10),
                }

            elif reasoning_type == ReasoningType.COMPOSITE:
                step_params = {
                    "max_depth": request.params.get("max_depth", 2),
                    "min_confidence": request.params.get("min_confidence", 0.6),
                    "composite_types": request.params.get("composite_types", ["relation", "rule"]),
                }

            elif reasoning_type == ReasoningType.MULTI_MODAL:
                step_params = {
                    "modalities": request.params.get("modalities", ["text", "vector", "structure"]),
                    "integration_method": request.params.get(
                        "integration_method", "weighted_average"
                    ),
                }

            execution_plan.append((reasoning_type, step_params))

        # 根据策略排序计划
        if request.strategy == InferenceStrategy.CONFIDENCE_FIRST:
            # 根据历史置信度重新排序
            # 这里简化为固定顺序：规则 > 关系 > 跨领域
            # 实际应用中可以使用历史数据动态排序
            priority_order = {
                ReasoningType.RULE: 1,
                ReasoningType.RELATION: 2,
                ReasoningType.CROSS_DOMAIN: 3,
                ReasoningType.COMPOSITE: 4,
                ReasoningType.MULTI_MODAL: 5,
                ReasoningType.META_REASONING: 6,
                ReasoningType.UNCERTAINTY: 7,
            }
            execution_plan.sort(key=lambda x: priority_order.get(x[0], 999))

        elif request.strategy == InferenceStrategy.BREADTH_FIRST:
            # 宽度优先：先搜索所有直接关系
            # 这里模拟为先进行关系推理，但将深度限制为1
            for i, (reasoning_type, params) in enumerate(execution_plan):
                if reasoning_type == ReasoningType.RELATION:
                    execution_plan[i] = (reasoning_type, {**params, "max_depth": 1})

            # 将关系推理放在前面
            execution_plan.sort(key=lambda x: 0 if x[0] == ReasoningType.RELATION else 1)

        elif request.strategy == InferenceStrategy.DEPTH_FIRST:
            # 深度优先：找到一条路径后深入探索
            # 这里模拟为先进行跨领域，然后是关系推理
            execution_plan.sort(key=lambda x: 0 if x[0] == ReasoningType.CROSS_DOMAIN else 1)

        return execution_plan

    def _should_continue_adaptive(
        self,
        current_results: List[InferenceResult],
        last_step: ReasoningStep,
        remaining_steps: List[Tuple[ReasoningType, Dict[str, Any]]],
    ) -> bool:
        """自适应策略是否应该继续执行"""
        # 如果没有剩余步骤，不继续
        if not remaining_steps:
            return False

        # 如果当前结果数量足够多且置信度足够高，不继续
        if len(current_results) >= 20:
            high_confidence_results = [r for r in current_results if r.confidence > 0.8]
            if len(high_confidence_results) >= 10:
                return False

        # 如果上一步执行时间过长，考虑实时性需求
        if last_step.execution_time > 5.0:  # 超过5秒
            # 只有当前结果很少或置信度低时才继续
            if len(current_results) < 5:
                return True
            high_confidence_results = [r for r in current_results if r.confidence > 0.7]
            return len(high_confidence_results) < 3

        # 默认继续
        return True

    async def _infer_relations_async(
        self,
        source_id: str,
        max_depth: int = 2,
        min_confidence: float = 0.6,
        relation_types: Optional[List[str]] = None,
    ) -> List[InferenceResult]:
        """异步执行关系推理"""
        # 在事件循环中执行同步方法
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            lambda: self.relation_inference.infer_new_relations(
                source_id=source_id,
                max_depth=max_depth,
                min_confidence=min_confidence,
                relation_types=relation_types,
            ),
        )

    async def _apply_rules_async(
        self, entity_id: str, rule_types: Optional[List[str]] = None, context: Dict[str, Any] = None
    ) -> List[InferenceResult]:
        """异步执行规则推理"""
        # 在事件循环中执行同步方法
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            lambda: self.rule_engine.apply_rules(
                entity_id=entity_id, rule_types=rule_types, context=context or {}
            ),
        )

    async def _find_cross_domain_connections_async(
        self, source_id: str, domains: Optional[List[str]] = None, max_connections: int = 10
    ) -> InferenceResult:
        """异步执行跨领域连接查找"""
        # 在事件循环中执行同步方法
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            None,
            lambda: self.cross_domain.find_connections(
                source_id=source_id, domains=domains, max_connections=max_connections
            ),
        )

    def _create_composite_analysis(
        self,
        source_id: str,
        relation_results: List[InferenceResult],
        rule_results: List[InferenceResult],
    ) -> Optional[InferenceResult]:
        """创建组合分析结果"""
        # 如果任一结果集为空，返回None
        if not relation_results or not rule_results:
            return None

        # 分析规则推断的属性与关系推断的关联
        rule_conclusions = {}
        for result in rule_results:
            if hasattr(result, "conclusion") and isinstance(result.conclusion, dict):
                conclusion_type = result.conclusion.get("type", "unknown")
                if conclusion_type not in rule_conclusions:
                    rule_conclusions[conclusion_type] = []
                rule_conclusions[conclusion_type].append(result)

        relation_types = {}
        for result in relation_results:
            if hasattr(result, "conclusion") and isinstance(result.conclusion, dict):
                relation_type = result.conclusion.get("relation_type", "unknown")
                if relation_type not in relation_types:
                    relation_types[relation_type] = []
                relation_types[relation_type].append(result)

        # 查找规则推断和关系推断之间的关联
        correlations = []
        for rule_type, rule_results_subset in rule_conclusions.items():
            for relation_type, relation_results_subset in relation_types.items():
                # 计算相关性
                correlation = self._calculate_correlation(
                    rule_results_subset, relation_results_subset
                )
                if correlation > 0.3:  # 设置相关性阈值
                    correlations.append(
                        {
                            "rule_type": rule_type,
                            "relation_type": relation_type,
                            "correlation": correlation,
                            "support_count": len(rule_results_subset)
                            + len(relation_results_subset),
                        }
                    )

        # 如果没有发现相关性，返回None
        if not correlations:
            return None

        # 对相关性排序
        correlations.sort(key=lambda x: (x["correlation"], x["support_count"]), reverse=True)

        # 创建组合分析结果
        explanation = f"对实体{source_id}的组合分析显示:\n"
        for corr in correlations[:3]:  # 只取前3个最强相关
            explanation += f"- {corr['rule_type']}规则与{corr['relation_type']}关系有{corr['correlation']:.2f}的相关性\n"

        # 计算综合置信度
        confidence = sum(c["correlation"] for c in correlations) / len(correlations)

        return InferenceResult(
            conclusion={
                "type": "composite_analysis",
                "correlations": correlations,
                "entity_id": source_id,
            },
            confidence=confidence,
            evidence=relation_results + rule_results,
            explanation=explanation,
            inference_type="composite",
        )

    def _calculate_correlation(
        self, rule_results: List[InferenceResult], relation_results: List[InferenceResult]
    ) -> float:
        """计算规则结果和关系结果之间的相关性"""
        # 这个方法可以根据实际需求实现
        # 这里简化为基于共同证据和结论相似性的计算

        # 获取所有规则证据ID
        rule_evidence_ids = set()
        for result in rule_results:
            if hasattr(result, "evidence") and result.evidence:
                for evidence in result.evidence:
                    if isinstance(evidence, dict) and "id" in evidence:
                        rule_evidence_ids.add(evidence["id"])

        # 获取所有关系证据ID
        relation_evidence_ids = set()
        for result in relation_results:
            if hasattr(result, "evidence") and result.evidence:
                for evidence in result.evidence:
                    if isinstance(evidence, dict) and "id" in evidence:
                        relation_evidence_ids.add(evidence["id"])

        # 计算证据重叠率
        common_evidence = rule_evidence_ids.intersection(relation_evidence_ids)
        evidence_overlap = (
            len(common_evidence)
            / (len(rule_evidence_ids) + len(relation_evidence_ids) - len(common_evidence))
            if rule_evidence_ids or relation_evidence_ids
            else 0
        )

        # 计算置信度相似性
        rule_confidences = [r.confidence for r in rule_results if hasattr(r, "confidence")]
        relation_confidences = [r.confidence for r in relation_results if hasattr(r, "confidence")]

        avg_rule_confidence = (
            sum(rule_confidences) / len(rule_confidences) if rule_confidences else 0
        )
        avg_relation_confidence = (
            sum(relation_confidences) / len(relation_confidences) if relation_confidences else 0
        )

        confidence_similarity = 1 - abs(avg_rule_confidence - avg_relation_confidence)

        # 综合计算相关性（简化模型）
        correlation = (evidence_overlap * 0.6) + (confidence_similarity * 0.4)

        return correlation

    async def _perform_multi_modal_inference(
        self, source_id: str, params: Dict[str, Any]
    ) -> List[InferenceResult]:
        """执行多模态推理"""
        modalities = params.get("modalities", ["text", "vector", "structure"])
        integration_method = params.get("integration_method", "weighted_average")

        results = []

        try:
            # 根据不同模态执行推理
            if "text" in modalities:
                # 基于文本属性的推理
                text_results = await self._infer_relations_async(
                    source_id=source_id,
                    max_depth=params.get("max_depth", 2),
                    min_confidence=params.get("min_confidence", 0.6),
                    relation_types=["has_description", "has_text", "has_comment"],
                )
                results.extend(text_results)

            if "vector" in modalities:
                # 基于向量嵌入的推理
                # 这里需要用到向量存储管理器
                vector_results = []

                # 获取实体向量（简化实现）
                entity_vector = self.base_engine.vector_storage.get_entity_vector(source_id)
                if entity_vector is not None:
                    # 查找相似实体
                    similar_entities = self.base_engine.vector_storage.find_similar_entities(
                        vector=entity_vector,
                        limit=params.get("vector_limit", 10),
                        min_similarity=params.get("min_similarity", 0.7),
                    )

                    # 为每个相似实体创建推理结果
                    for entity_id, similarity in similar_entities:
                        vector_results.append(
                            InferenceResult(
                                conclusion={
                                    "type": "vector_similarity",
                                    "source_id": source_id,
                                    "target_id": entity_id,
                                    "similarity": similarity,
                                },
                                confidence=similarity,
                                evidence=[{"id": source_id}, {"id": entity_id}],
                                explanation=f"基于向量相似度({similarity:.2f})推断实体{source_id}与{entity_id}相关",
                                inference_type="vector_similarity",
                            )
                        )

                results.extend(vector_results)

            if "structure" in modalities:
                # 基于结构关系的推理
                structure_results = await self._infer_relations_async(
                    source_id=source_id,
                    max_depth=params.get("max_depth", 2),
                    min_confidence=params.get("min_confidence", 0.6),
                    relation_types=["contains", "part_of", "has_component"],
                )
                results.extend(structure_results)

            # 整合多模态结果
            integrated_results = self._integrate_multi_modal_results(
                results=results, source_id=source_id, integration_method=integration_method
            )

            return integrated_results

        except Exception as e:
            logger.error(f"执行多模态推理出错: {e}", exc_info=True)
            return []

    def _integrate_multi_modal_results(
        self,
        results: List[InferenceResult],
        source_id: str,
        integration_method: str = "weighted_average",
    ) -> List[InferenceResult]:
        """整合多模态推理结果"""
        if not results:
            return []

        # 按推理类型分组
        results_by_type = {}
        for result in results:
            inference_type = result.inference_type
            if inference_type not in results_by_type:
                results_by_type[inference_type] = []
            results_by_type[inference_type].append(result)

        integrated_results = []

        # 整合方法
        if integration_method == "weighted_average":
            # 为每种推理类型分配权重
            weights = {
                "relation": 0.4,
                "vector_similarity": 0.3,
                "rule": 0.3,
                "composite": 0.5,
                "unknown": 0.1,
            }

            # 按照实体ID分组，整合关于相同实体的不同类型推理
            entity_results = {}

            for result in results:
                target_id = None

                if isinstance(result.conclusion, dict):
                    if "target_id" in result.conclusion:
                        target_id = result.conclusion["target_id"]
                    elif (
                        "entity_id" in result.conclusion
                        and result.conclusion["entity_id"] != source_id
                    ):
                        target_id = result.conclusion["entity_id"]

                if target_id:
                    if target_id not in entity_results:
                        entity_results[target_id] = []
                    entity_results[target_id].append(result)

            # 为每个实体创建整合结果
            for target_id, entity_result_list in entity_results.items():
                if len(entity_result_list) <= 1:
                    # 如果只有一个结果，直接使用
                    integrated_results.extend(entity_result_list)
                    continue

                # 计算加权平均置信度
                weighted_confidence = 0
                total_weight = 0

                for result in entity_result_list:
                    result_type = result.inference_type
                    weight = weights.get(result_type, 0.1)
                    weighted_confidence += result.confidence * weight
                    total_weight += weight

                if total_weight > 0:
                    integrated_confidence = weighted_confidence / total_weight
                else:
                    integrated_confidence = 0

                # 收集所有证据
                all_evidence = []
                for result in entity_result_list:
                    if hasattr(result, "evidence") and result.evidence:
                        all_evidence.extend(result.evidence)

                # 创建解释
                explanation = (
                    f"通过多模态推理整合得出源实体{source_id}与目标实体{target_id}的关联:\n"
                )
                result_types = set(r.inference_type for r in entity_result_list)
                explanation += f"- 使用的推理类型: {', '.join(result_types)}\n"
                explanation += f"- 证据数量: {len(all_evidence)}\n"
                explanation += f"- 整合置信度: {integrated_confidence:.2f}"

                # 创建整合结果
                integrated_result = InferenceResult(
                    conclusion={
                        "type": "multi_modal_integration",
                        "source_id": source_id,
                        "target_id": target_id,
                        "component_types": list(result_types),
                    },
                    confidence=integrated_confidence,
                    evidence=all_evidence,
                    explanation=explanation,
                    inference_type="multi_modal",
                )

                integrated_results.append(integrated_result)

        elif integration_method == "max_confidence":
            # 选择每个实体的最高置信度结果
            entity_max_results = {}

            for result in results:
                target_id = None

                if isinstance(result.conclusion, dict):
                    if "target_id" in result.conclusion:
                        target_id = result.conclusion["target_id"]
                    elif (
                        "entity_id" in result.conclusion
                        and result.conclusion["entity_id"] != source_id
                    ):
                        target_id = result.conclusion["entity_id"]

                if target_id:
                    if (
                        target_id not in entity_max_results
                        or result.confidence > entity_max_results[target_id].confidence
                    ):
                        entity_max_results[target_id] = result

            integrated_results = list(entity_max_results.values())

        else:
            # 未实现的整合方法，返回原始结果
            logger.warning(f"未实现的多模态整合方法: {integration_method}")
            integrated_results = results

        return integrated_results

    async def _apply_meta_reasoning(
        self, results: List[InferenceResult], chain: InferenceChain
    ) -> List[InferenceResult]:
        """应用元推理规则"""
        if not self.meta_reasoning_rules or not results:
            return results

        enhanced_results = []

        # 应用每条元推理规则
        for rule in self.meta_reasoning_rules:
            rule_type = rule.get("type", "unknown")
            rule_condition = rule.get("condition", lambda r: True)
            rule_action = rule.get("action")

            if not rule_action:
                continue

            # 筛选符合条件的结果
            matching_results = [r for r in results if rule_condition(r)]

            if not matching_results:
                continue

            # 应用规则动作
            try:
                action_results = rule_action(matching_results, chain)
                if isinstance(action_results, list):
                    enhanced_results.extend(action_results)
                elif action_results:
                    enhanced_results.append(action_results)
            except Exception as e:
                logger.error(f"应用元推理规则{rule_type}时出错: {e}", exc_info=True)

        # 合并结果
        # 如果没有元推理结果，返回原始结果
        if not enhanced_results:
            return results

        # 移除重复结果
        seen_conclusions = set()
        unique_results = []

        for result in results + enhanced_results:
            # 为结论创建唯一标识
            conclusion_key = str(result.conclusion)
            if conclusion_key not in seen_conclusions:
                seen_conclusions.add(conclusion_key)
                unique_results.append(result)

        return unique_results

    def register_meta_reasoning_rule(
        self,
        rule_type: str,
        condition: Callable[[InferenceResult], bool],
        action: Callable[
            [List[InferenceResult], InferenceChain],
            Union[List[InferenceResult], InferenceResult, None],
        ],
    ) -> None:
        """
        注册元推理规则

        Args:
            rule_type: 规则类型名称
            condition: 用于筛选结果的条件函数
            action: 应用于筛选结果的动作函数
        """
        self.meta_reasoning_rules.append(
            {"type": rule_type, "condition": condition, "action": action}
        )
        logger.info(f"注册了元推理规则: {rule_type}")

    async def create_streaming_inference(self, request: InferenceRequest) -> str:
        """
        创建流式推理

        Args:
            request: 推理请求

        Returns:
            流ID
        """
        # 创建推理链
        chain = InferenceChain(request)
        self.inference_chains[chain.chain_id] = chain
        chain.status = "running"

        # 创建流缓冲区
        buffer = StreamingResultsBuffer[InferenceResult]()
        self.streaming_buffers[chain.chain_id] = buffer

        # 启动异步推理任务
        asyncio.create_task(self._run_streaming_inference(request, chain, buffer))

        return chain.chain_id

    async def _run_streaming_inference(
        self,
        request: InferenceRequest,
        chain: InferenceChain,
        buffer: StreamingResultsBuffer[InferenceResult],
    ) -> None:
        """运行流式推理"""
        try:
            # 执行推理
            results, _ = await self.infer_with_strategy(request)

            # 完成缓冲区
            await buffer.complete()

            # 完成推理链
            chain.complete(results)

        except Exception as e:
            logger.error(f"流式推理出错: {e}", exc_info=True)
            chain.fail(str(e))
            await buffer.complete()

    async def get_streaming_results(self, chain_id: str) -> AsyncIterator[InferenceResult]:
        """
        获取流式推理结果

        Args:
            chain_id: 推理链ID

        Returns:
            异步结果迭代器
        """
        if chain_id not in self.streaming_buffers:
            raise ValueError(f"找不到推理链: {chain_id}")

        buffer = self.streaming_buffers[chain_id]
        async for result in buffer.get_results():
            yield result

    def optimize_query(self, params: Optional[QueryOptimizationParams] = None) -> Dict[str, Any]:
        """
        优化查询参数

        根据历史查询性能数据优化查询参数。

        Args:
            params: 查询优化参数

        Returns:
            优化后的参数
        """
        # 使用提供的参数或默认参数
        query_params = params or self.default_query_params

        # 获取统计信息
        stats = self.base_engine.get_inference_stats()

        # 根据统计信息调整参数
        optimized_params = query_params.to_dict()

        # 根据缓存命中率调整缓存设置
        cache_size = stats.get("cache_size", 0)
        if cache_size > 1000:
            # 缓存较大，可能需要减少TTL
            optimized_params["cache_ttl"] = min(optimized_params.get("cache_ttl", 3600), 1800)

        # 根据总推理次数调整深度
        total_inferences = stats.get("total_inferences", 0)
        if total_inferences > 10000:
            # 系统使用频繁，控制深度避免过载
            optimized_params["max_depth"] = min(optimized_params.get("max_depth", 3), 2)

        # 根据关系推理统计调整参数
        relation_stats = stats.get("relation_inference", {})
        avg_time = relation_stats.get("average_time", 0)
        if avg_time > 2.0:  # 超过2秒
            # 关系推理较慢，减少结果数量
            optimized_params["max_results_per_step"] = min(
                optimized_params.get("max_results_per_step", 50), 30
            )

        # 根据规则引擎统计调整参数
        rule_stats = stats.get("rule_engine", {})
        rule_success_rate = rule_stats.get("success_rate", 1.0)
        if rule_success_rate < 0.7:  # 低于70%成功率
            # 规则引擎成功率低，提高最小置信度
            optimized_params["min_confidence"] = max(
                optimized_params.get("min_confidence", 0.5), 0.6
            )

        return optimized_params

    def get_chain_status(self, chain_id: str) -> Dict[str, Any]:
        """
        获取推理链状态

        Args:
            chain_id: 推理链ID

        Returns:
            推理链状态
        """
        if chain_id not in self.inference_chains:
            return {"error": f"找不到推理链: {chain_id}"}

        chain = self.inference_chains[chain_id]
        return chain.to_dict()

    def get_all_chains(self) -> List[Dict[str, Any]]:
        """
        获取所有推理链

        Returns:
            所有推理链状态列表
        """
        return [chain.to_dict() for chain in self.inference_chains.values()]

    def close_chain(self, chain_id: str) -> None:
        """
        关闭推理链

        Args:
            chain_id: 推理链ID
        """
        if chain_id in self.inference_chains:
            chain = self.inference_chains[chain_id]
            if chain.status == "running":
                chain.fail("手动关闭")

            # 移除流缓冲区（如有）
            if chain_id in self.streaming_buffers:
                del self.streaming_buffers[chain_id]

            logger.info(f"关闭了推理链: {chain_id}")

    def clear_old_chains(self, max_age_hours: int = 24) -> int:
        """
        清除旧的推理链

        Args:
            max_age_hours: 最大保留时间（小时）

        Returns:
            清除的推理链数量
        """
        current_time = time.time()
        max_age_seconds = max_age_hours * 3600

        chains_to_remove = []
        for chain_id, chain in self.inference_chains.items():
            # 检查链是否已完成且年龄超过阈值
            if chain.status in ["completed", "failed"]:
                if chain.end_time and (current_time - chain.end_time) > max_age_seconds:
                    chains_to_remove.append(chain_id)

                    # 移除流缓冲区（如有）
                    if chain_id in self.streaming_buffers:
                        del self.streaming_buffers[chain_id]

        # 移除旧链
        for chain_id in chains_to_remove:
            del self.inference_chains[chain_id]

        logger.info(f"清除了{len(chains_to_remove)}个旧推理链")
        return len(chains_to_remove)

    def get_enhanced_stats(self) -> Dict[str, Any]:
        """
        获取增强型引擎统计信息

        Returns:
            统计信息
        """
        # 获取基础统计
        base_stats = self.base_engine.get_inference_stats()

        # 增强型统计
        enhanced_stats = {
            "base_stats": base_stats,
            "active_chains": sum(
                1 for chain in self.inference_chains.values() if chain.status == "running"
            ),
            "completed_chains": sum(
                1 for chain in self.inference_chains.values() if chain.status == "completed"
            ),
            "failed_chains": sum(
                1 for chain in self.inference_chains.values() if chain.status == "failed"
            ),
            "total_chains": len(self.inference_chains),
            "streaming_buffers": len(self.streaming_buffers),
            "meta_reasoning_rules": len(self.meta_reasoning_rules),
            "cache_stats": self.cache_stats,
        }

        return enhanced_stats

    def close(self) -> None:
        """关闭引擎"""
        # 关闭所有推理链
        for chain_id in list(self.inference_chains.keys()):
            self.close_chain(chain_id)

        # 清理资源
        self.inference_chains.clear()
        self.streaming_buffers.clear()
        self.meta_reasoning_rules.clear()

        # 关闭基础引擎
        self.base_engine.close()

        logger.info("增强型推理引擎已关闭")


def enhance_inference_engine(base_engine: InferenceEngine) -> EnhancedInferenceEngine:
    """
    增强推理引擎

    用增强型引擎封装基础推理引擎，提供更高级的推理能力。

    Args:
        base_engine: 基础推理引擎

    Returns:
        增强型推理引擎
    """
    return EnhancedInferenceEngine(base_engine)
