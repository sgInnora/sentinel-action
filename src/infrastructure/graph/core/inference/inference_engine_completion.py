"""
知识推理引擎完善模块

提供对现有推理引擎的完善，实现复合推理、流式推理和推理链的完整流程，
优化推理性能和资源使用，为安全分析提供更高级的推理能力。
"""

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..graph_query import GraphQuery
from ..relation_manager import RelationManager

# 导入向量存储和关系管理器
from ..vector_storage import VectorStorageManager
from .domain_transfer_enhancement import EnhancedCrossDomainConnector
from .inference_engine import InferenceEngine, InferenceResult
from .inference_engine_enhancement import (
    InferenceChain,
    InferenceRequest,
    InferenceStrategy,
    QueryOptimizationParams,
    ReasoningStep,
    ReasoningType,
)
from .relation_inference_enhancement import EnhancedRelationInferenceEngine
from .rule_engine_enhancement import EnhancedRuleEngine
from .uncertainty_enhancement import EnhancedUncertaintyHandler


# 配置日志
logger = logging.getLogger(__name__)


class ComprehensiveInferenceEngine:
    """
    综合推理引擎

    提供完整的推理功能，支持复合推理、多模态推理、流式推理和推理链，
    优化推理性能和资源使用，为安全分析提供高级推理能力。
    """

    def __init__(
        self,
        base_engine: Optional[InferenceEngine] = None,
        relation_manager: Optional[RelationManager] = None,
        graph_query: Optional[GraphQuery] = None,
        vector_storage: Optional[VectorStorageManager] = None,
        config: Dict[str, Any] = None,
    ):
        """
        初始化综合推理引擎

        Args:
            base_engine: 基础推理引擎，如果提供则使用其组件
            relation_manager: 关系管理器
            graph_query: 图查询
            vector_storage: 向量存储管理器
            config: 配置参数
        """
        # 初始化配置
        self.config = config or {}

        # 如果提供了基础引擎，则使用其组件
        if base_engine:
            self.relation_manager = base_engine.relation_manager
            self.graph_query = base_engine.graph_query
            self.vector_storage = base_engine.vector_storage
        else:
            # 否则创建新的组件
            self.relation_manager = relation_manager or RelationManager()
            self.vector_storage = vector_storage or VectorStorageManager()
            self.graph_query = graph_query or GraphQuery(
                relation_manager=self.relation_manager, vector_storage=self.vector_storage
            )

        # 创建增强的推理组件
        self.relation_inference = EnhancedRelationInferenceEngine(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            config=self.config.get("relation_inference", {}),
        )

        self.rule_engine = EnhancedRuleEngine(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            config=self.config.get("rule_engine", {}),
        )

        self.uncertainty_handler = EnhancedUncertaintyHandler(
            config=self.config.get("uncertainty", {})
        )

        self.cross_domain = EnhancedCrossDomainConnector(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            vector_storage=self.vector_storage,
            config=self.config.get("cross_domain", {}),
        )

        # 推理缓存
        self.chain_cache: Dict[str, InferenceChain] = {}
        self.result_cache: Dict[str, List[InferenceResult]] = {}

        # 线程池和事件循环
        self.executor = ThreadPoolExecutor(
            max_workers=self.config.get("max_workers", 10), thread_name_prefix="InferenceThread"
        )

        # 推理请求队列
        self.request_queue: List[InferenceRequest] = []

        # 结果回调
        self.on_inference_complete: Optional[Callable[[str, List[InferenceResult]], None]] = None
        self.on_chain_step_complete: Optional[Callable[[str, ReasoningStep], None]] = None

        logger.info("综合推理引擎初始化完成")

    def process_inference_request(self, request: InferenceRequest) -> str:
        """
        处理推理请求

        提交推理请求，返回链ID，后续可以通过链ID获取结果。

        Args:
            request: 推理请求

        Returns:
            推理链ID
        """
        # 创建推理链
        chain = InferenceChain(request)

        # 缓存推理链
        self.chain_cache[chain.chain_id] = chain

        # 启动推理处理
        self.executor.submit(self._process_chain, chain)

        return chain.chain_id

    def _process_chain(self, chain: InferenceChain) -> None:
        """
        处理推理链

        根据推理策略和类型处理推理链。

        Args:
            chain: 推理链
        """
        request = chain.request
        chain.status = "running"
        start_time = time.time()

        try:
            # 根据策略选择处理方法
            if request.strategy == InferenceStrategy.PARALLEL:
                results = self._process_parallel(chain)
            elif request.strategy == InferenceStrategy.SEQUENTIAL:
                results = self._process_sequential(chain)
            else:
                # 默认使用并行处理
                results = self._process_parallel(chain)

            # 更新推理链
            chain.complete(results)

            # 缓存结果
            self.result_cache[chain.chain_id] = results

            # 触发回调
            if self.on_inference_complete:
                self.on_inference_complete(chain.chain_id, results)

        except Exception as e:
            logger.error(f"处理推理链时出错: {e}", exc_info=True)
            chain.fail(str(e))

        logger.info(f"推理链 {chain.chain_id} 处理完成，耗时 {time.time() - start_time:.2f}s")

    def _process_parallel(self, chain: InferenceChain) -> List[InferenceResult]:
        """
        并行处理推理

        并行执行不同类型的推理。

        Args:
            chain: 推理链

        Returns:
            推理结果列表
        """
        request = chain.request
        all_results: List[InferenceResult] = []
        futures = []

        # 并行执行各种推理
        for reasoning_type in request.reasoning_types:
            # 创建推理步骤
            step = ReasoningStep(
                reasoning_type=reasoning_type,
                input_data={"source_id": request.source_id, "params": request.params},
            )

            # 添加步骤到链中
            chain.add_step(step)

            # 提交任务
            future = self.executor.submit(
                self._execute_reasoning_step, step, request.source_id, request.params
            )
            futures.append((future, step))

        # 等待所有任务完成
        for future, step in futures:
            try:
                result = future.result(timeout=request.timeout)
                if isinstance(result, list):
                    all_results.extend(result)
                elif result:
                    all_results.append(result)

                # 更新步骤信息
                step.output_result = result[0] if isinstance(result, list) and result else result
                step.confidence = (
                    getattr(step.output_result, "confidence", 0.0) if step.output_result else 0.0
                )

                # 触发步骤完成回调
                if self.on_chain_step_complete:
                    self.on_chain_step_complete(chain.chain_id, step)

            except Exception as e:
                logger.error(f"执行推理步骤时出错: {e}", exc_info=True)
                step.status = "failed"
                step.error = str(e)

        # 限制结果数量
        if request.max_results and len(all_results) > request.max_results:
            # 按置信度排序
            all_results.sort(key=lambda r: r.confidence, reverse=True)
            all_results = all_results[: request.max_results]

        return all_results

    def _process_sequential(self, chain: InferenceChain) -> List[InferenceResult]:
        """
        顺序处理推理

        按顺序执行不同类型的推理，前一步的结果可作为后一步的输入。

        Args:
            chain: 推理链

        Returns:
            推理结果列表
        """
        request = chain.request
        current_results: List[InferenceResult] = []

        # 按顺序执行各种推理
        for idx, reasoning_type in enumerate(request.reasoning_types):
            # 创建推理步骤
            step = ReasoningStep(
                reasoning_type=reasoning_type,
                input_data={
                    "source_id": request.source_id,
                    "params": request.params,
                    "previous_results": current_results,
                },
            )

            # 添加步骤到链中
            chain.add_step(step)

            try:
                # 执行推理步骤
                step_start = time.time()
                step.status = "running"

                result = self._execute_reasoning_step(
                    step, request.source_id, request.params, previous_results=current_results
                )

                step.execution_time = time.time() - step_start
                step.status = "completed"

                # 更新当前结果
                if isinstance(result, list):
                    current_results = result
                    if result:
                        step.output_result = result[0]
                        step.confidence = result[0].confidence
                elif result:
                    current_results = [result]
                    step.output_result = result
                    step.confidence = result.confidence

                # 触发步骤完成回调
                if self.on_chain_step_complete:
                    self.on_chain_step_complete(chain.chain_id, step)

            except Exception as e:
                logger.error(f"执行推理步骤时出错: {e}", exc_info=True)
                step.status = "failed"
                step.error = str(e)
                break

        # 限制结果数量
        if request.max_results and len(current_results) > request.max_results:
            # 按置信度排序
            current_results.sort(key=lambda r: r.confidence, reverse=True)
            current_results = current_results[: request.max_results]

        return current_results

    def _execute_reasoning_step(
        self,
        step: ReasoningStep,
        source_id: str,
        params: Dict[str, Any],
        previous_results: Optional[List[InferenceResult]] = None,
    ) -> Union[InferenceResult, List[InferenceResult]]:
        """
        执行单个推理步骤

        根据推理类型执行相应的推理。

        Args:
            step: 推理步骤
            source_id: 源实体ID
            params: 参数
            previous_results: 前一步的结果

        Returns:
            推理结果
        """
        step.status = "running"
        step_start = time.time()
        result = None

        try:
            # 根据推理类型执行推理
            if step.reasoning_type == ReasoningType.RELATION:
                # 关系推理
                max_depth = params.get("max_depth", 2)
                min_confidence = params.get("min_confidence", 0.6)
                result = self.relation_inference.infer_new_relations(
                    source_id=source_id,
                    max_depth=max_depth,
                    min_confidence=min_confidence,
                    previous_results=previous_results,
                )

            elif step.reasoning_type == ReasoningType.RULE:
                # 规则推理
                rule_types = params.get("rule_types", None)
                context = params.get("context", {})
                result = self.rule_engine.apply_rules(
                    entity_id=source_id,
                    rule_types=rule_types,
                    context=context,
                    previous_results=previous_results,
                )

            elif step.reasoning_type == ReasoningType.CROSS_DOMAIN:
                # 跨领域推理
                domains = params.get("domains", None)
                max_connections = params.get("max_connections", 10)
                result = self.cross_domain.find_connections(
                    source_id=source_id,
                    domains=domains,
                    max_connections=max_connections,
                    previous_results=previous_results,
                )

            elif step.reasoning_type == ReasoningType.UNCERTAINTY:
                # 不确定性推理
                if previous_results:
                    enhanced_results = []
                    for prev_result in previous_results:
                        enhanced_result = self.uncertainty_handler.process_result(
                            prev_result, advanced_analysis=True
                        )
                        enhanced_results.append(enhanced_result)
                    result = enhanced_results
                else:
                    result = []

            elif step.reasoning_type == ReasoningType.COMPOSITE:
                # 组合推理
                result = self._execute_composite_reasoning(
                    source_id=source_id, params=params, previous_results=previous_results
                )

            elif step.reasoning_type == ReasoningType.MULTI_MODAL:
                # 多模态推理
                result = self._execute_multi_modal_reasoning(
                    source_id=source_id, params=params, previous_results=previous_results
                )

            elif step.reasoning_type == ReasoningType.META_REASONING:
                # 元推理
                result = self._execute_meta_reasoning(
                    source_id=source_id, params=params, previous_results=previous_results
                )

            else:
                raise ValueError(f"不支持的推理类型: {step.reasoning_type}")

            # 更新步骤状态
            step.status = "completed"
            step.execution_time = time.time() - step_start
            return result

        except Exception as e:
            step.status = "failed"
            step.error = str(e)
            step.execution_time = time.time() - step_start
            logger.error(f"推理步骤执行出错: {e}", exc_info=True)
            raise

    def _execute_composite_reasoning(
        self,
        source_id: str,
        params: Dict[str, Any],
        previous_results: Optional[List[InferenceResult]] = None,
    ) -> List[InferenceResult]:
        """
        执行组合推理

        结合多种推理方法进行更复杂的推理。

        Args:
            source_id: 源实体ID
            params: 参数
            previous_results: 前一步的结果

        Returns:
            推理结果列表
        """
        logger.info(f"执行组合推理: {source_id}")

        # 使用前一步结果作为关系推理的起点
        results = []

        # 1. 先进行关系推理
        relation_results = self.relation_inference.infer_new_relations(
            source_id=source_id,
            max_depth=params.get("max_depth", 2),
            min_confidence=params.get("min_confidence", 0.6),
        )

        # 2. 对关系推理的结果应用规则
        context = {"initial_entity": source_id}
        for relation_result in relation_results:
            # 从关系结果中提取相关实体
            related_entities = []
            if hasattr(relation_result, "conclusion") and isinstance(
                relation_result.conclusion, dict
            ):
                target_id = relation_result.conclusion.get("target_id")
                if target_id:
                    related_entities.append(target_id)

            # 对相关实体应用规则
            for entity_id in related_entities:
                rule_results = self.rule_engine.apply_rules(
                    entity_id=entity_id, rule_types=params.get("rule_types"), context=context
                )
                results.extend(rule_results)

        # 3. 合并结果，加入原始的关系推理结果
        results.extend(relation_results)

        # 4. 处理不确定性
        enhanced_results = []
        for result in results:
            enhanced_result = self.uncertainty_handler.process_result(
                result, advanced_analysis=True
            )
            enhanced_results.append(enhanced_result)

        # 5. 按置信度排序
        enhanced_results.sort(key=lambda r: r.confidence, reverse=True)

        return enhanced_results

    def _execute_multi_modal_reasoning(
        self,
        source_id: str,
        params: Dict[str, Any],
        previous_results: Optional[List[InferenceResult]] = None,
    ) -> List[InferenceResult]:
        """
        执行多模态推理

        结合多种数据模态进行推理。

        Args:
            source_id: 源实体ID
            params: 参数
            previous_results: 前一步的结果

        Returns:
            推理结果列表
        """
        logger.info(f"执行多模态推理: {source_id}")

        # 1. 获取实体的多模态数据
        entity = self.relation_manager.get_entity(source_id)
        if not entity:
            return []

        results = []

        # 2. 结合向量和结构化数据
        if params.get("use_vector", True):
            # 使用向量存储进行相似性搜索
            vector_results = self.vector_storage.similarity_search(
                entity_id=source_id,
                top_k=params.get("top_k", 10),
                min_score=params.get("min_score", 0.7),
            )

            # 将向量结果转换为推理结果
            for vr in vector_results:
                result = InferenceResult(
                    conclusion={
                        "relation_type": "semantically_similar",
                        "source_id": source_id,
                        "target_id": vr["id"],
                        "similarity": vr["score"],
                    },
                    confidence=vr["score"],
                    evidence=[vr],
                    explanation=f"通过向量相似性推断的关系，相似度: {vr['score']:.4f}",
                    inference_type="multi_modal_vector",
                )
                results.append(result)

        # 3. 结合图结构进行推理
        if params.get("use_graph", True):
            # 使用图查询获取结构信息
            graph_data = self.graph_query.get_subgraph(
                root_id=source_id,
                max_depth=params.get("graph_depth", 1),
                relation_types=params.get("relation_types"),
            )

            # 分析图结构特征
            if graph_data and "nodes" in graph_data and "edges" in graph_data:
                nodes = graph_data["nodes"]
                edges = graph_data["edges"]

                # 简单的度中心性分析
                node_degrees = {}
                for edge in edges:
                    src = edge.get("source")
                    tgt = edge.get("target")
                    if src:
                        node_degrees[src] = node_degrees.get(src, 0) + 1
                    if tgt:
                        node_degrees[tgt] = node_degrees.get(tgt, 0) + 1

                # 找出度最高的节点（除了源节点）
                high_degree_nodes = sorted(
                    [
                        (node_id, degree)
                        for node_id, degree in node_degrees.items()
                        if node_id != source_id
                    ],
                    key=lambda x: x[1],
                    reverse=True,
                )[:5]

                # 为高度中心的节点创建推理结果
                for node_id, degree in high_degree_nodes:
                    # 查找节点信息
                    node_info = next((n for n in nodes if n.get("id") == node_id), {})

                    result = InferenceResult(
                        conclusion={
                            "relation_type": "structural_importance",
                            "source_id": source_id,
                            "target_id": node_id,
                            "node_degree": degree,
                            "node_type": node_info.get("type", "unknown"),
                        },
                        confidence=min(0.5 + (degree / 10), 0.95),  # 基于度的置信度
                        evidence=[{"graph_analysis": "degree_centrality", "value": degree}],
                        explanation=f"基于图结构分析的重要节点，连接度: {degree}",
                        inference_type="multi_modal_graph",
                    )
                    results.append(result)

        # 4. 处理不确定性
        for result in results:
            self.uncertainty_handler.process_result(result)

        # 5. 按置信度排序
        results.sort(key=lambda r: r.confidence, reverse=True)

        return results

    def _execute_meta_reasoning(
        self,
        source_id: str,
        params: Dict[str, Any],
        previous_results: Optional[List[InferenceResult]] = None,
    ) -> List[InferenceResult]:
        """
        执行元推理

        分析和评估先前的推理结果，生成元级推理结果。

        Args:
            source_id: 源实体ID
            params: 参数
            previous_results: 前一步的结果

        Returns:
            推理结果列表
        """
        logger.info(f"执行元推理: {source_id}")

        if not previous_results:
            logger.warning("执行元推理需要先前的推理结果")
            return []

        meta_results = []

        # 1. 分析推理结果的一致性
        consistency_scores = {}
        conclusion_groups = {}

        # 对结论进行分组
        for result in previous_results:
            if hasattr(result, "conclusion"):
                # 将结论序列化为字符串作为键
                if isinstance(result.conclusion, dict):
                    key = json.dumps(result.conclusion, sort_keys=True)
                else:
                    key = str(result.conclusion)

                if key not in conclusion_groups:
                    conclusion_groups[key] = []

                conclusion_groups[key].append(result)

        # 计算一致性分数
        for key, group in conclusion_groups.items():
            # 一致性分数 = 该结论的数量 / 总结果数量
            consistency = len(group) / len(previous_results)
            # 平均置信度
            avg_confidence = sum(r.confidence for r in group) / len(group)

            consistency_scores[key] = {
                "consistency": consistency,
                "avg_confidence": avg_confidence,
                "combined_score": (consistency + avg_confidence) / 2,
                "results": group,
            }

        # 2. 生成元推理结果
        for key, score_data in consistency_scores.items():
            if score_data["combined_score"] > params.get("meta_threshold", 0.6):
                # 从组中取第一个结果作为代表
                sample_result = score_data["results"][0]

                meta_result = InferenceResult(
                    conclusion={
                        "meta_type": "consistency_analysis",
                        "original_conclusion": sample_result.conclusion,
                        "consistency": score_data["consistency"],
                        "avg_confidence": score_data["avg_confidence"],
                        "supporting_count": len(score_data["results"]),
                        "total_count": len(previous_results),
                    },
                    confidence=score_data["combined_score"],
                    evidence=[
                        {
                            "id": (
                                r.conclusion.get("id")
                                if isinstance(r.conclusion, dict)
                                else "unknown"
                            ),
                            "confidence": r.confidence,
                            "type": r.inference_type,
                        }
                        for r in score_data["results"]
                    ],
                    explanation=f"元推理分析: 一致性 {score_data['consistency']:.2f}, 平均置信度 {score_data['avg_confidence']:.2f}",
                    inference_type="meta_reasoning",
                )

                meta_results.append(meta_result)

        # 3. 按综合分数排序
        meta_results.sort(key=lambda r: r.confidence, reverse=True)

        return meta_results

    async def async_inference_request(self, request: InferenceRequest) -> str:
        """
        异步推理请求

        异步提交推理请求，返回链ID。

        Args:
            request: 推理请求

        Returns:
            推理链ID
        """
        return await asyncio.get_running_loop().run_in_executor(
            self.executor, self.process_inference_request, request
        )

    async def stream_inference_results(self, chain_id: str) -> AsyncIterator[Dict[str, Any]]:
        """
        流式获取推理结果

        以流的形式返回推理结果，每完成一个步骤就返回一次。

        Args:
            chain_id: 推理链ID

        Yields:
            推理结果
        """
        # 检查链是否存在
        chain = self.chain_cache.get(chain_id)
        if not chain:
            raise ValueError(f"找不到推理链: {chain_id}")

        # 已完成的步骤集合
        completed_steps = set()

        # 循环直到推理链完成或失败
        while chain.status == "running":
            # 检查是否有新完成的步骤
            for step in chain.steps:
                if step.step_id not in completed_steps and step.status in ["completed", "failed"]:
                    # 添加到已完成集合
                    completed_steps.add(step.step_id)

                    # 返回步骤结果
                    yield {
                        "type": "step",
                        "chain_id": chain_id,
                        "step_id": step.step_id,
                        "status": step.status,
                        "reasoning_type": step.reasoning_type.name,
                        "confidence": step.confidence,
                        "execution_time": step.execution_time,
                        "error": step.error,
                        "result": step.output_result.to_dict() if step.output_result else None,
                    }

            # 检查链是否已完成
            if chain.status != "running":
                break

            # 等待一小段时间
            await asyncio.sleep(0.1)

        # 返回最终结果
        final_results = self.result_cache.get(chain_id, [])
        yield {
            "type": "final",
            "chain_id": chain_id,
            "status": chain.status,
            "execution_time": (chain.end_time or time.time()) - chain.start_time,
            "result_count": len(final_results),
            "results": [r.to_dict() for r in final_results],
        }

    def get_chain_status(self, chain_id: str) -> Dict[str, Any]:
        """
        获取推理链状态

        Args:
            chain_id: 推理链ID

        Returns:
            推理链状态
        """
        chain = self.chain_cache.get(chain_id)
        if not chain:
            return {"error": f"找不到推理链: {chain_id}"}

        return chain.to_dict()

    def get_inference_results(self, chain_id: str) -> List[Dict[str, Any]]:
        """
        获取推理结果

        Args:
            chain_id: 推理链ID

        Returns:
            推理结果列表
        """
        results = self.result_cache.get(chain_id, [])
        return [r.to_dict() for r in results]

    def set_inference_callback(
        self,
        on_complete: Optional[Callable[[str, List[InferenceResult]], None]] = None,
        on_step_complete: Optional[Callable[[str, ReasoningStep], None]] = None,
    ) -> None:
        """
        设置推理回调

        Args:
            on_complete: 推理完成回调
            on_step_complete: 步骤完成回调
        """
        self.on_inference_complete = on_complete
        self.on_chain_step_complete = on_step_complete

    def optimize_inference_performance(self, settings: Dict[str, Any] = None) -> None:
        """
        优化推理性能

        Args:
            settings: 性能设置
        """
        settings = settings or {}

        # 调整线程池大小
        if "max_workers" in settings:
            max_workers = settings["max_workers"]
            # 关闭旧线程池
            self.executor.shutdown(wait=True)
            # 创建新线程池
            self.executor = ThreadPoolExecutor(
                max_workers=max_workers, thread_name_prefix="InferenceThread"
            )
            logger.info(f"调整线程池大小为 {max_workers}")

        # 清理缓存
        if settings.get("clear_cache", False):
            self.chain_cache.clear()
            self.result_cache.clear()
            logger.info("已清除推理缓存")

        # 调整各组件性能设置
        if "relation_inference" in settings:
            self.relation_inference.optimize_performance(settings["relation_inference"])

        if "rule_engine" in settings:
            self.rule_engine.optimize_performance(settings["rule_engine"])

        if "cross_domain" in settings:
            self.cross_domain.optimize_performance(settings["cross_domain"])

    def close(self) -> None:
        """关闭推理引擎"""
        # 关闭线程池
        self.executor.shutdown(wait=True)

        # 关闭各组件
        self.relation_inference.close()
        self.rule_engine.close()
        self.cross_domain.close()

        # 清除缓存
        self.chain_cache.clear()
        self.result_cache.clear()

        logger.info("综合推理引擎已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建推理引擎
    engine = ComprehensiveInferenceEngine()

    # 创建推理请求
    request = InferenceRequest(
        source_id="entity1",
        reasoning_types=[ReasoningType.RELATION, ReasoningType.RULE],
        strategy=InferenceStrategy.PARALLEL,
        params={"max_depth": 2, "min_confidence": 0.6},
    )

    # 处理推理请求
    chain_id = engine.process_inference_request(request)
    print(f"推理链ID: {chain_id}")

    # 等待处理完成
    import time

    time.sleep(2)

    # 获取结果
    status = engine.get_chain_status(chain_id)
    print(f"推理链状态: {status}")

    results = engine.get_inference_results(chain_id)
    print(f"推理结果数量: {len(results)}")

    # 关闭
    engine.close()
