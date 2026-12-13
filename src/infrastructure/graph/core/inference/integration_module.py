"""
知识图谱推理系统集成模块

整合完善的知识推理引擎、关系推理功能和规则推理机制，
提供完整的知识图谱推理能力，支持复杂推理和高级查询。
"""

import logging
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..graph_query import GraphQuery
from ..relation_manager import RelationManager
from ..vector_storage import VectorStorageManager
from .cross_domain import CrossDomainConnector


try:
    from .domain_transfer_enhancement import EnhancedCrossDomainConnector
except ImportError:
    EnhancedCrossDomainConnector = None

from .inference_engine import InferenceEngine, InferenceResult


try:
    from .inference_engine_completion import ComprehensiveInferenceEngine
except ImportError:
    ComprehensiveInferenceEngine = None

from .inference_engine_enhancement import (
    EnhancedInferenceEngine,
    InferenceChain,
    InferenceRequest,
    InferenceStrategy,
    ReasoningType,
)


try:
    from .performance_optimization import PerformanceOptimizationModule, QueryOptimizationManager
except ImportError:
    PerformanceOptimizationModule = None
    QueryOptimizationManager = None

from .relation_inference import RelationInferenceEngine


try:
    from .relation_inference_completion import (
        CompletedRelationInferenceEngine,
        PathAnalysisMethod,
        ProbabilisticRelationModel,
        RelationPathAnalyzer,
    )
except ImportError:
    CompletedRelationInferenceEngine = PathAnalysisMethod = None
    ProbabilisticRelationModel = RelationPathAnalyzer = None

try:
    from .relation_inference_enhancement import (
        EnhancedRelationInferenceEngine,
        RelationInferenceEnhancement,
    )
except ImportError:
    # Actual class is RelationInferenceEnhancer, not RelationInferenceEnhancement
    EnhancedRelationInferenceEngine = None
    RelationInferenceEnhancement = None
from .rule_engine import Rule, RuleEngine


try:
    from .rule_engine_completion import (
        CompletedRuleEngine,
        RuleTemplate,
        RuleTemplateType,
        VersionedRuleSet,
    )
except ImportError:
    CompletedRuleEngine = RuleTemplate = RuleTemplateType = VersionedRuleSet = None

try:
    from .rule_engine_enhancement import CompoundRule, EnhancedRuleEngine, RuleAction, RuleCondition
except ImportError:
    CompoundRule = EnhancedRuleEngine = RuleAction = RuleCondition = None

try:
    from .rule_engine_enhancement_extension import RuleReasoningEnhancement
except ImportError:
    RuleReasoningEnhancement = None

from .system_integration import (
    AIModelIntegration,
    APIService,
    Neo4jIntegration,
    SystemIntegration,
    UnifiedAnalysisEngine,
    VectorStorageIntegration,
)
from .uncertainty import UncertaintyHandler
from .uncertainty_enhancement import EnhancedUncertaintyHandler


# 配置日志
logger = logging.getLogger(__name__)


class KnowledgeGraphInferenceSystem:
    """
    知识图谱推理系统

    整合完善的知识推理引擎、关系推理功能和规则推理机制，
    提供完整的知识图谱推理能力，支持复杂推理和高级查询。
    """

    def __init__(
        self,
        relation_manager: Optional[RelationManager] = None,
        graph_query: Optional[GraphQuery] = None,
        vector_storage: Optional[VectorStorageManager] = None,
        config: Dict[str, Any] = None,
    ):
        """
        初始化知识图谱推理系统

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

        # 初始化推理引擎
        self.inference_engine = ComprehensiveInferenceEngine(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            vector_storage=self.vector_storage,
            config=self.config.get("inference_engine", {}),
        )

        # 初始化关系推理引擎
        self.relation_inference = CompletedRelationInferenceEngine(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            config=self.config.get("relation_inference", {}),
        )

        # 初始化规则引擎
        self.rule_engine = CompletedRuleEngine(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            config=self.config.get("rule_engine", {}),
        )

        # 初始化不确定性处理器
        self.uncertainty_handler = EnhancedUncertaintyHandler(
            config=self.config.get("uncertainty", {})
        )

        # 初始化跨领域连接器
        self.cross_domain = EnhancedCrossDomainConnector(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            vector_storage=self.vector_storage,
            config=self.config.get("cross_domain", {}),
        )

        # 路径分析器
        self.path_analyzer = RelationPathAnalyzer(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            config=self.config.get("path_analyzer", {}),
        )

        # 概率关系模型
        self.prob_model = ProbabilisticRelationModel(
            relation_manager=self.relation_manager, config=self.config.get("prob_model", {})
        )

        # 初始化性能优化模块
        self.performance_optimization = PerformanceOptimizationModule(
            config=self.config.get("performance_optimization", {})
        )

        # 初始化关系推理增强模块
        self.relation_inference_enhancement = RelationInferenceEnhancement(
            relation_manager=self.relation_manager,
            graph_query=self.graph_query,
            config=self.config.get("relation_inference_enhancement", {}),
        )

        # 初始化规则推理增强模块
        self.rule_reasoning_enhancement = RuleReasoningEnhancement(
            config=self.config.get("rule_reasoning_enhancement", {})
        )

        # 初始化系统集成模块
        self.system_integration = None
        if self.config.get("enable_system_integration", True):
            self.system_integration = SystemIntegration(
                config=self.config.get("system_integration", {})
            )
            self.system_integration.initialize()
            self.system_integration.integrate_inference_components()
            logger.info("系统集成模块初始化完成")

        # 结果缓存
        self.result_cache: Dict[str, Any] = {}

        logger.info("知识图谱推理系统初始化完成")

    def perform_inference(
        self,
        source_id: str,
        reasoning_types: List[str] = None,
        strategy: str = "parallel",
        params: Dict[str, Any] = None,
    ) -> Union[List[InferenceResult], str]:
        """
        执行推理

        执行指定类型的推理。

        Args:
            source_id: 源实体ID
            reasoning_types: 推理类型列表
            strategy: 推理策略
            params: 参数

        Returns:
            推理结果列表或任务ID
        """
        # 参数默认值
        reasoning_types = reasoning_types or ["relation", "rule"]
        params = params or {}

        # 转换推理类型
        reasoning_type_enums = []
        for rt in reasoning_types:
            if rt.upper() in ReasoningType.__members__:
                reasoning_type_enum = ReasoningType[rt.upper()]
                reasoning_type_enums.append(reasoning_type_enum)
            else:
                logger.warning(f"未知的推理类型: {rt}")

        # 转换推理策略
        if strategy.upper() in InferenceStrategy.__members__:
            strategy_enum = InferenceStrategy[strategy.upper()]
        else:
            logger.warning(f"未知的推理策略: {strategy}，使用默认策略PARALLEL")
            strategy_enum = InferenceStrategy.PARALLEL

        # 创建推理请求
        request = InferenceRequest(
            source_id=source_id,
            reasoning_types=reasoning_type_enums,
            strategy=strategy_enum,
            params=params,
        )

        # 提交推理请求
        chain_id = self.inference_engine.process_inference_request(request)

        # 返回任务ID
        return chain_id

    def get_inference_results(self, chain_id: str) -> List[Dict[str, Any]]:
        """
        获取推理结果

        Args:
            chain_id: 链ID

        Returns:
            推理结果列表
        """
        return self.inference_engine.get_inference_results(chain_id)

    def get_inference_status(self, chain_id: str) -> Dict[str, Any]:
        """
        获取推理状态

        Args:
            chain_id: 链ID

        Returns:
            推理状态
        """
        return self.inference_engine.get_chain_status(chain_id)

    def analyze_relation_paths(
        self,
        source_id: str,
        target_id: str,
        method: str = "semantic_paths",
        max_depth: int = 3,
        max_paths: int = 10,
    ) -> Dict[str, Any]:
        """
        分析关系路径

        分析两个实体之间的关系路径。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            method: 路径分析方法
            max_depth: 最大路径深度
            max_paths: 最大路径数量

        Returns:
            路径分析结果
        """
        # 转换分析方法
        try:
            method_enum = PathAnalysisMethod[method.upper()]
        except KeyError:
            logger.warning(f"未知的路径分析方法: {method}，使用默认方法SEMANTIC_PATHS")
            method_enum = PathAnalysisMethod.SEMANTIC_PATHS

        # 调用路径分析器
        result = self.path_analyzer.analyze_paths(
            source_id=source_id,
            target_id=target_id,
            method=method_enum,
            max_depth=max_depth,
            max_paths=max_paths,
        )

        # 转换为字典
        return {
            "source_id": result.source_id,
            "target_id": result.target_id,
            "method": result.method.value,
            "paths": result.paths,
            "stats": result.stats,
            "execution_time": result.execution_time,
            "path_count": len(result.paths),
        }

    def predict_relation(
        self, source_id: str, target_id: str, relation_type: str
    ) -> Dict[str, Any]:
        """
        预测关系

        预测两个实体之间特定关系的概率。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型

        Returns:
            预测结果
        """
        # 调用概率模型
        probability = self.relation_inference.predict_relation_probability(
            source_id=source_id, target_id=target_id, relation_type=relation_type
        )

        # 构造结果
        result = {
            "source_id": source_id,
            "target_id": target_id,
            "relation_type": relation_type,
            "probability": probability,
            "timestamp": time.time(),
        }

        return result

    def apply_rule_set(
        self, entity_id: str, rule_set_name: str, context: Dict[str, Any] = None
    ) -> Union[List[Dict[str, Any]], str]:
        """
        应用规则集

        对实体应用规则集。

        Args:
            entity_id: 实体ID
            rule_set_name: 规则集名称
            context: 上下文

        Returns:
            推理结果列表或任务ID
        """
        # 调用规则引擎
        results = self.rule_engine.apply_rule_set(
            entity_id=entity_id, rule_set_name=rule_set_name, context=context or {}
        )

        # 如果结果是字符串，表示是分布式执行的任务ID
        if isinstance(results, str):
            return results

        # 否则转换结果为字典
        return [result.to_dict() for result in results]

    def get_rule_set_results(self, task_id: str) -> List[Dict[str, Any]]:
        """
        获取规则集执行结果

        Args:
            task_id: 任务ID

        Returns:
            推理结果列表
        """
        # 调用规则引擎获取分布式结果
        results = self.rule_engine.get_distributed_results(task_id)

        # 转换结果为字典
        return [result.to_dict() for result in results]

    def recommend_rules(self, entity_id: str, max_count: int = 5) -> List[Dict[str, Any]]:
        """
        推荐规则

        为实体推荐适用的规则。

        Args:
            entity_id: 实体ID
            max_count: 最大推荐数量

        Returns:
            推荐规则列表
        """
        # 调用规则推荐器
        return self.rule_engine.recommend_rules_for_entity(
            entity_id=entity_id, max_recommendations=max_count
        )

    def create_rule_template(
        self,
        template_type: str,
        name: str,
        description: str,
        parameters: Dict[str, Dict[str, Any]],
        template_code: str,
        tags: List[str] = None,
    ) -> str:
        """
        创建规则模板

        Args:
            template_type: 模板类型
            name: 模板名称
            description: 模板描述
            parameters: 参数定义
            template_code: 模板代码
            tags: 标签

        Returns:
            模板ID
        """
        # 转换模板类型
        try:
            template_type_enum = RuleTemplateType[template_type.upper()]
        except KeyError:
            logger.warning(f"未知的模板类型: {template_type}，使用默认类型ENTITY_ATTRIBUTE")
            template_type_enum = RuleTemplateType.ENTITY_ATTRIBUTE

        # 生成模板ID
        import uuid

        template_id = f"template-{uuid.uuid4()}"

        # 创建模板
        template = RuleTemplate(
            template_id=template_id,
            template_type=template_type_enum,
            name=name,
            description=description,
            parameters=parameters,
            template_code=template_code,
            tags=tags,
        )

        # 添加到规则引擎
        self.rule_engine.add_rule_template(template)

        return template_id

    def create_rule_set(self, name: str, description: str = None) -> bool:
        """
        创建规则集

        Args:
            name: 规则集名称
            description: 规则集描述

        Returns:
            是否成功
        """
        # 创建规则集
        rule_set = self.rule_engine.create_rule_set(name, description)

        return rule_set is not None

    def add_rule_to_set(
        self, rule_set_name: str, rule_id: str, rule_def: Dict[str, Any]
    ) -> Optional[str]:
        """
        向规则集添加规则

        Args:
            rule_set_name: 规则集名称
            rule_id: 规则ID
            rule_def: 规则定义

        Returns:
            版本号
        """
        return self.rule_engine.add_rule_to_set(
            rule_set_name=rule_set_name, rule_id=rule_id, rule_def=rule_def
        )

    def instantiate_template(
        self, template_id: str, param_values: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        实例化模板

        Args:
            template_id: 模板ID
            param_values: 参数值

        Returns:
            规则定义
        """
        return self.rule_engine.instantiate_template(
            template_id=template_id, param_values=param_values
        )

    def find_cross_domain_connections(
        self, source_id: str, domains: List[str] = None, max_connections: int = 10
    ) -> Dict[str, Any]:
        """
        查找跨领域连接

        查找实体在不同领域之间的潜在连接。

        Args:
            source_id: 源实体ID
            domains: 目标领域列表
            max_connections: 最大连接数

        Returns:
            连接结果
        """
        # 调用跨领域连接器
        result = self.cross_domain.find_connections(
            source_id=source_id, domains=domains, max_connections=max_connections
        )

        # 转换为字典
        return result.to_dict()

    def evaluate_uncertainty(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """
        评估不确定性

        评估推理结果的不确定性。

        Args:
            result: 推理结果

        Returns:
            不确定性评估结果
        """
        # 转换为InferenceResult对象
        inference_result = InferenceResult.from_dict(result)

        # 调用不确定性处理器
        enhanced_result = self.uncertainty_handler.process_result(
            inference_result, advanced_analysis=True
        )

        # 转换为字典
        return enhanced_result.to_dict()

    def get_templates(self, template_type: str = None) -> List[Dict[str, Any]]:
        """
        获取规则模板

        Args:
            template_type: 模板类型

        Returns:
            模板列表
        """
        # 转换模板类型
        template_type_enum = None
        if template_type:
            try:
                template_type_enum = RuleTemplateType[template_type.upper()]
            except KeyError:
                logger.warning(f"未知的模板类型: {template_type}")

        # 获取模板
        templates = self.rule_engine.get_rule_templates(template_type_enum)

        # 转换为字典
        return [template.to_dict() for template in templates]

    def get_rule_sets(self) -> List[Dict[str, Any]]:
        """
        获取规则集

        Returns:
            规则集列表
        """
        # 获取规则集
        rule_sets = []
        for name, rule_set in self.rule_engine.rule_sets.items():
            rule_sets.append(
                {
                    "name": rule_set.name,
                    "description": rule_set.description,
                    "rule_count": sum(len(versions) for versions in rule_set.rules.values()),
                    "created_at": rule_set.created_at,
                    "updated_at": rule_set.updated_at,
                }
            )

        return rule_sets

    def save_rule_set(self, name: str, file_path: str) -> bool:
        """
        保存规则集

        Args:
            name: 规则集名称
            file_path: 文件路径

        Returns:
            是否成功
        """
        return self.rule_engine.save_rule_set(name, file_path)

    def load_rule_set(self, file_path: str) -> Optional[str]:
        """
        加载规则集

        Args:
            file_path: 文件路径

        Returns:
            规则集名称
        """
        return self.rule_engine.load_rule_set(file_path)

    def get_performance_metrics(self) -> Dict[str, Any]:
        """
        获取性能指标

        Returns:
            性能指标
        """
        return {
            "inference_engine": self.inference_engine.get_performance_metrics(),
            "relation_inference": self.relation_inference.get_performance_metrics(),
            "rule_engine": self.rule_engine.get_execution_stats(),
        }

    def clear_caches(self) -> None:
        """清除缓存"""
        # 清除各组件缓存
        self.result_cache.clear()
        self.path_analyzer.clear_cache()
        self.rule_engine.recommender.clear_cache()

        logger.info("已清除知识图谱推理系统缓存")

    def connect_database(self, connection_manager: Any) -> None:
        """
        连接到数据库

        Args:
            connection_manager: 数据库连接管理器
        """
        if self.system_integration:
            self.system_integration.inference_system.connect_database(connection_manager)
            logger.info("已连接到数据库")

    def connect_vector_storage(self, vector_storage: Any) -> None:
        """
        连接到向量存储

        Args:
            vector_storage: 向量存储管理器
        """
        if self.system_integration:
            self.system_integration.inference_system.connect_vector_storage(vector_storage)
            logger.info("已连接到向量存储")

    def perform_integrated_knowledge_query(
        self, query_text: str, include_ai: bool = True
    ) -> Dict[str, Any]:
        """
        执行集成知识查询

        利用所有系统组件执行综合查询。

        Args:
            query_text: 查询文本
            include_ai: 是否包含AI分析

        Returns:
            查询结果
        """
        if not self.system_integration:
            logger.warning("系统集成模块未启用")
            return {"error": "系统集成模块未启用"}

        return self.system_integration.perform_knowledge_query(
            query_text, include_vectors=True, include_ai_verification=include_ai
        )

    def verify_knowledge_statement(self, statement: str) -> Dict[str, Any]:
        """
        验证知识陈述

        使用所有系统组件验证知识陈述的准确性。

        Args:
            statement: 知识陈述

        Returns:
            验证结果
        """
        if not self.system_integration:
            logger.warning("系统集成模块未启用")
            return {"error": "系统集成模块未启用"}

        return self.system_integration.verify_knowledge_statement(statement)

    def get_system_metrics(self) -> Dict[str, Any]:
        """
        获取系统指标

        获取所有系统组件的性能指标。

        Returns:
            系统指标
        """
        metrics = self.get_performance_metrics()

        if self.system_integration:
            metrics["system_integration"] = self.system_integration.get_system_metrics()

        return metrics

    def close(self) -> None:
        """关闭系统"""
        # 关闭各组件
        self.inference_engine.close()
        self.relation_inference.close()
        self.rule_engine.close()
        self.cross_domain.close()

        # 关闭系统集成模块
        if self.system_integration:
            self.system_integration.shutdown()

        # 清除缓存
        self.clear_caches()

        logger.info("知识图谱推理系统已关闭")


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建知识图谱推理系统 (启用系统集成)
    system = KnowledgeGraphInferenceSystem(config={"enable_system_integration": True})

    # 基础推理示例
    chain_id = system.perform_inference(
        source_id="entity1", reasoning_types=["relation", "rule"], strategy="parallel"
    )

    print(f"推理任务ID: {chain_id}")

    # 获取结果
    results = system.get_inference_results(chain_id)
    print(f"推理结果数量: {len(results)}")

    # 系统集成示例
    if system.system_integration:
        # 执行集成知识查询
        knowledge_query_result = system.perform_integrated_knowledge_query(
            query_text="环保技术在智能城市中的应用", include_ai=True
        )
        print(
            f"知识查询结果摘要: {knowledge_query_result.get('graph_results', {}).get('nodes', [])[0] if knowledge_query_result.get('graph_results', {}).get('nodes', []) else '无结果'}"
        )

        # 验证知识陈述
        verification_result = system.verify_knowledge_statement(
            statement="环保技术可以减少智能城市的能源消耗"
        )
        print(f"知识验证结果: 置信度={verification_result.get('confidence', 0)}")

        # 获取系统指标
        metrics = system.get_system_metrics()
        print(
            f"系统性能指标: {metrics['system_integration'].keys() if 'system_integration' in metrics else '系统集成未启用'}"
        )

    # 关闭系统
    system.close()
