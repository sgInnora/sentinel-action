"""
推理引擎模块

提供基于知识图谱的推理引擎基础类，整合各种推理方法，包括关系推理、
规则推理和不确定性推理。为安全分析提供高级推理能力。
"""

import json
import logging
import time
from collections.abc import Callable
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

# 导入相关模块
from ..entity_model import EntityModel, EntityType
from ..graph_query import GraphQuery
from ..relation_manager import RelationManager, RelationQuery
from ..relation_model import RelationModel, RelationType
from ..vector_storage import VectorStorageManager
from .cross_domain import CrossDomainConnector

# 导入推理结果模型（必须在规则引擎前导入以避免循环导入）
from .models import InferenceResult
from .relation_inference import RelationInferenceEngine

# 推理引擎组件（后续实现）
from .rule_engine import RuleEngine
from .uncertainty import UncertaintyHandler


class InferenceType(Enum):
    """推理类型枚举"""

    RELATION = "relation"
    RULE = "rule"
    CROSS_DOMAIN = "cross_domain"
    UNCERTAINTY = "uncertainty"
    COMPOSITE = "composite"


# 配置日志
logger = logging.getLogger(__name__)


class InferenceEngine:
    """
    推理引擎

    基于知识图谱的综合推理引擎，整合多种推理方法，为安全分析提供高级推理能力。
    """

    def __init__(
        self,
        relation_manager: Optional[RelationManager] = None,
        graph_query: Optional[GraphQuery] = None,
        vector_storage: Optional[VectorStorageManager] = None,
        config: Dict[str, Any] = None,
    ):
        """
        初始化推理引擎

        Args:
            relation_manager: 关系管理器
            graph_query: 图查询
            vector_storage: 向量存储管理器
            config: 配置参数
        """
        # 初始化配置
        self.config = config or {}

        # 初始化知识图谱组件
        self.relation_manager = relation_manager or RelationManager()
        self.vector_storage = vector_storage or VectorStorageManager()
        self.graph_query = graph_query or GraphQuery(
            relation_manager=self.relation_manager, vector_storage=self.vector_storage
        )

        # 初始化推理组件
        self.rule_engine = RuleEngine(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            config=self.config.get("rule_engine", {}),
        )

        self.relation_inference = RelationInferenceEngine(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            config=self.config.get("relation_inference", {}),
        )

        self.uncertainty_handler = UncertaintyHandler(config=self.config.get("uncertainty", {}))

        self.cross_domain = CrossDomainConnector(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            vector_storage=self.vector_storage,
            config=self.config.get("cross_domain", {}),
        )

        # 初始化结果缓存
        self.result_cache = {}

        # 初始化推理回调
        self.on_new_inference = lambda result: None

        logger.info("推理引擎初始化完成")

    def infer_new_relations(
        self, source_id: str, max_depth: int = 2, min_confidence: float = 0.6
    ) -> List[InferenceResult]:
        """
        推理新的关系

        基于现有知识图谱推断可能存在的新关系。

        Args:
            source_id: 源实体ID
            max_depth: 最大推理深度
            min_confidence: 最小置信度

        Returns:
            推理结果列表
        """
        # 调用关系推理引擎
        results = self.relation_inference.infer_new_relations(
            source_id=source_id, max_depth=max_depth, min_confidence=min_confidence
        )

        # 处理不确定性
        for result in results:
            self.uncertainty_handler.process_result(result)

            # 触发回调
            self._trigger_inference_callback(result)

            # 缓存结果
            cache_key = f"relation_inference_{source_id}_{result.conclusion.get('relation_type', 'unknown')}"
            self.result_cache[cache_key] = result

        return results

    def apply_rules(
        self, entity_id: str, rule_types: Optional[List[str]] = None, context: Dict[str, Any] = None
    ) -> List[InferenceResult]:
        """
        应用规则进行推理

        基于预定义规则对实体进行推理。

        Args:
            entity_id: 实体ID
            rule_types: 规则类型列表
            context: 上下文信息

        Returns:
            推理结果列表
        """
        # 调用规则引擎
        results = self.rule_engine.apply_rules(
            entity_id=entity_id, rule_types=rule_types, context=context or {}
        )

        # 处理不确定性
        for result in results:
            self.uncertainty_handler.process_result(result)

            # 触发回调
            self._trigger_inference_callback(result)

            # 缓存结果
            cache_key = f"rule_inference_{entity_id}_{result.inference_type}"
            self.result_cache[cache_key] = result

        return results

    def find_cross_domain_connections(
        self, source_id: str, domains: List[str] = None, max_connections: int = 10
    ) -> InferenceResult:
        """
        查找跨领域连接

        识别实体在不同领域之间的潜在连接。

        Args:
            source_id: 源实体ID
            domains: 目标领域列表
            max_connections: 最大连接数

        Returns:
            推理结果
        """
        # 调用跨领域连接器
        result = self.cross_domain.find_connections(
            source_id=source_id, domains=domains, max_connections=max_connections
        )

        # 处理不确定性
        self.uncertainty_handler.process_result(result)

        # 触发回调
        self._trigger_inference_callback(result)

        # 缓存结果
        cache_key = f"cross_domain_{source_id}_{'-'.join(domains or ['all'])}"
        self.result_cache[cache_key] = result

        return result

    def explain_inference(self, inference_id: str) -> Dict[str, Any]:
        """
        解释推理过程

        提供推理过程的详细解释。

        Args:
            inference_id: 推理结果ID或缓存键

        Returns:
            推理解释
        """
        # 从缓存中获取结果
        result = self.result_cache.get(inference_id)

        if not result:
            logger.warning(f"找不到推理结果: {inference_id}")
            return {"error": "找不到推理结果"}

        # 基础解释
        explanation = {
            "conclusion": result.conclusion,
            "confidence": result.confidence,
            "inference_type": result.inference_type,
            "evidence_count": len(result.evidence),
            "explanation": result.explanation,
            "detailed_evidence": [],
        }

        # 添加详细证据
        for evidence in result.evidence:
            if isinstance(evidence, dict) and "id" in evidence:
                # 获取关系或实体的详细信息
                evidence_detail = self._get_evidence_detail(evidence)
                explanation["detailed_evidence"].append(evidence_detail)
            else:
                explanation["detailed_evidence"].append(evidence)

        # 添加不确定性信息
        uncertainty_info = self.uncertainty_handler.explain_uncertainty(result)
        explanation["uncertainty"] = uncertainty_info

        return explanation

    def _get_evidence_detail(self, evidence: Dict[str, Any]) -> Dict[str, Any]:
        """获取证据的详细信息"""
        evidence_id = evidence.get("id")
        evidence_type = evidence.get("type", "unknown")

        if evidence_type == "relation":
            # 获取关系详情
            relation = self.relation_manager.get_relation(evidence_id)
            if relation:
                return relation.to_dict()

        # 如果无法获取详情，返回原始证据
        return evidence

    def register_inference_callback(self, callback: Callable[[InferenceResult], None]) -> None:
        """
        注册推理回调函数

        Args:
            callback: 回调函数，接收推理结果作为参数
        """
        self.on_new_inference = callback

    def _trigger_inference_callback(self, result: InferenceResult) -> None:
        """触发推理回调"""
        if self.on_new_inference:
            try:
                self.on_new_inference(result)
            except Exception as e:
                logger.error(f"执行推理回调时出错: {e}")

    def get_inference_stats(self) -> Dict[str, Any]:
        """
        获取推理统计信息

        Returns:
            统计信息
        """
        # 收集各组件的统计信息
        relation_stats = self.relation_inference.get_stats()
        rule_stats = self.rule_engine.get_stats()
        cross_domain_stats = self.cross_domain.get_stats()

        # 合并统计信息
        stats = {
            "relation_inference": relation_stats,
            "rule_engine": rule_stats,
            "cross_domain": cross_domain_stats,
            "cache_size": len(self.result_cache),
            "total_inferences": sum(
                [
                    relation_stats.get("total_inferences", 0),
                    rule_stats.get("total_inferences", 0),
                    cross_domain_stats.get("total_inferences", 0),
                ]
            ),
        }

        return stats

    def clear_cache(self) -> None:
        """清除结果缓存"""
        self.result_cache.clear()
        logger.info("已清除推理结果缓存")

    def close(self) -> None:
        """关闭推理引擎"""
        # 关闭各组件
        self.relation_inference.close()
        self.rule_engine.close()
        self.cross_domain.close()

        # 清除缓存
        self.clear_cache()

        logger.info("推理引擎已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建推理引擎
    engine = InferenceEngine()

    # 注册推理回调
    def on_inference(result: Any) -> None:
        print(f"新推理结果: {result.inference_type}, 置信度: {result.confidence}")

    engine.register_inference_callback(on_inference)

    # 运行推理
    results = engine.infer_new_relations("entity1")
    print(f"推断了 {len(results)} 个新关系")

    # 关闭
    engine.close()
