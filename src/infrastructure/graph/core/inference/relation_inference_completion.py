"""
关系推理功能完善模块

提供对现有关系推理引擎的完善，实现关系路径分析器、概率关系模型优化、
关系预测优化和关系权重自适应调整，为安全分析提供更精准的关系推理能力。
"""

import logging
import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..entity_model import EntityModel, EntityType
from ..graph_query import GraphQuery
from ..relation_manager import RelationManager, RelationQuery
from ..relation_model import RelationModel, RelationType
from .relation_inference import RelationInferenceEngine
from .relation_inference_enhancement import EnhancedRelationInferenceEngine


# 配置日志
logger = logging.getLogger(__name__)


class PathAnalysisMethod(Enum):
    """路径分析方法"""

    SHORTEST_PATH = "shortest_path"  # 最短路径
    ALL_SIMPLE_PATHS = "all_simple_paths"  # 所有简单路径
    WEIGHTED_PATHS = "weighted_paths"  # 加权路径
    SEMANTIC_PATHS = "semantic_paths"  # 语义路径
    STATISTICAL_PATHS = "statistical_paths"  # 统计路径


@dataclass
class PathAnalysisResult:
    """路径分析结果"""

    source_id: str
    target_id: str
    paths: List[List[Dict[str, Any]]]
    method: PathAnalysisMethod
    stats: Dict[str, Any] = field(default_factory=dict)
    execution_time: float = 0.0


class RelationPathAnalyzer:
    """关系路径分析器"""

    def __init__(
        self,
        relation_manager: RelationManager,
        graph_query: GraphQuery,
        config: Dict[str, Any] = None,
    ):
        """
        初始化关系路径分析器

        Args:
            relation_manager: 关系管理器
            graph_query: 图查询
            config: 配置参数
        """
        self.relation_manager = relation_manager
        self.graph_query = graph_query
        self.config = config or {}

        # 缓存
        self.path_cache: Dict[str, PathAnalysisResult] = {}

        logger.info("关系路径分析器初始化完成")

    def analyze_paths(
        self,
        source_id: str,
        target_id: str,
        method: PathAnalysisMethod = PathAnalysisMethod.SHORTEST_PATH,
        max_depth: int = 3,
        max_paths: int = 10,
        relation_types: Optional[List[str]] = None,
    ) -> PathAnalysisResult:
        """
        分析两个实体之间的路径

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            method: 路径分析方法
            max_depth: 最大路径深度
            max_paths: 最大路径数量
            relation_types: 关系类型过滤

        Returns:
            路径分析结果
        """
        # 缓存键
        cache_key = f"{source_id}_{target_id}_{method.value}_{max_depth}_{max_paths}_{'-'.join(relation_types or [])}"

        # 检查缓存
        if cache_key in self.path_cache:
            return self.path_cache[cache_key]

        # 开始计时
        start_time = time.time()

        # 根据方法选择分析函数
        if method == PathAnalysisMethod.SHORTEST_PATH:
            paths, stats = self._find_shortest_paths(
                source_id, target_id, max_depth, relation_types
            )
        elif method == PathAnalysisMethod.ALL_SIMPLE_PATHS:
            paths, stats = self._find_all_simple_paths(
                source_id, target_id, max_depth, max_paths, relation_types
            )
        elif method == PathAnalysisMethod.WEIGHTED_PATHS:
            paths, stats = self._find_weighted_paths(
                source_id, target_id, max_depth, max_paths, relation_types
            )
        elif method == PathAnalysisMethod.SEMANTIC_PATHS:
            paths, stats = self._find_semantic_paths(
                source_id, target_id, max_depth, max_paths, relation_types
            )
        elif method == PathAnalysisMethod.STATISTICAL_PATHS:
            paths, stats = self._find_statistical_paths(
                source_id, target_id, max_depth, max_paths, relation_types
            )
        else:
            paths, stats = self._find_shortest_paths(
                source_id, target_id, max_depth, relation_types
            )

        # 限制返回路径数量
        if max_paths and len(paths) > max_paths:
            paths = paths[:max_paths]

        # 构造结果
        result = PathAnalysisResult(
            source_id=source_id,
            target_id=target_id,
            paths=paths,
            method=method,
            stats=stats,
            execution_time=time.time() - start_time,
        )

        # 缓存结果
        self.path_cache[cache_key] = result

        return result

    def _find_shortest_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int,
        relation_types: Optional[List[str]] = None,
    ) -> Tuple[List[List[Dict[str, Any]]], Dict[str, Any]]:
        """
        查找最短路径

        使用广度优先搜索找到最短路径。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大路径深度
            relation_types: 关系类型过滤

        Returns:
            (路径列表, 统计信息)
        """
        logger.info(f"查找从 {source_id} 到 {target_id} 的最短路径")

        # 使用图查询
        shortest_paths = self.graph_query.find_shortest_paths(
            source_id=source_id,
            target_id=target_id,
            max_depth=max_depth,
            relation_types=relation_types,
        )

        # 统计信息
        stats = {
            "path_count": len(shortest_paths),
            "min_length": min((len(p) for p in shortest_paths), default=0),
            "max_length": max((len(p) for p in shortest_paths), default=0),
            "avg_length": sum((len(p) for p in shortest_paths), default=0)
            / max(len(shortest_paths), 1),
            "method": "breadth_first_search",
        }

        return shortest_paths, stats

    def _find_all_simple_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int,
        max_paths: int,
        relation_types: Optional[List[str]] = None,
    ) -> Tuple[List[List[Dict[str, Any]]], Dict[str, Any]]:
        """
        查找所有简单路径

        使用深度优先搜索找到所有简单路径。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大路径深度
            max_paths: 最大路径数量
            relation_types: 关系类型过滤

        Returns:
            (路径列表, 统计信息)
        """
        logger.info(f"查找从 {source_id} 到 {target_id} 的所有简单路径")

        # 使用图查询
        all_paths = self.graph_query.find_all_paths(
            source_id=source_id,
            target_id=target_id,
            max_depth=max_depth,
            max_paths=max_paths,
            relation_types=relation_types,
        )

        # 统计信息
        stats = {
            "path_count": len(all_paths),
            "min_length": min((len(p) for p in all_paths), default=0),
            "max_length": max((len(p) for p in all_paths), default=0),
            "avg_length": (
                sum(len(p) for p in all_paths) / max(len(all_paths), 1) if all_paths else 0
            ),
            "method": "depth_first_search",
        }

        return all_paths, stats

    def _find_weighted_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int,
        max_paths: int,
        relation_types: Optional[List[str]] = None,
    ) -> Tuple[List[List[Dict[str, Any]]], Dict[str, Any]]:
        """
        查找加权路径

        使用Dijkstra算法找到加权最短路径。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大路径深度
            max_paths: 最大路径数量
            relation_types: 关系类型过滤

        Returns:
            (路径列表, 统计信息)
        """
        logger.info(f"查找从 {source_id} 到 {target_id} 的加权路径")

        # 使用图查询
        weighted_paths = self.graph_query.find_weighted_paths(
            source_id=source_id,
            target_id=target_id,
            max_depth=max_depth,
            max_paths=max_paths,
            relation_types=relation_types,
            weight_property="weight",  # 使用权重属性
        )

        # 计算路径权重
        path_weights = []
        for path in weighted_paths:
            # 计算路径总权重
            total_weight = sum(edge.get("weight", 1.0) for edge in path)
            path_weights.append(total_weight)

        # 统计信息
        stats = {
            "path_count": len(weighted_paths),
            "min_length": min((len(p) for p in weighted_paths), default=0),
            "max_length": max((len(p) for p in weighted_paths), default=0),
            "avg_length": (
                sum(len(p) for p in weighted_paths) / max(len(weighted_paths), 1)
                if weighted_paths
                else 0
            ),
            "min_weight": min(path_weights, default=0),
            "max_weight": max(path_weights, default=0),
            "avg_weight": sum(path_weights) / max(len(path_weights), 1) if path_weights else 0,
            "method": "dijkstra_algorithm",
        }

        return weighted_paths, stats

    def _find_semantic_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int,
        max_paths: int,
        relation_types: Optional[List[str]] = None,
    ) -> Tuple[List[List[Dict[str, Any]]], Dict[str, Any]]:
        """
        查找语义路径

        使用语义相似度来找到语义上有意义的路径。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大路径深度
            max_paths: 最大路径数量
            relation_types: 关系类型过滤

        Returns:
            (路径列表, 统计信息)
        """
        logger.info(f"查找从 {source_id} 到 {target_id} 的语义路径")

        # 获取所有路径
        all_paths = self.graph_query.find_all_paths(
            source_id=source_id,
            target_id=target_id,
            max_depth=max_depth,
            max_paths=max_paths * 2,  # 获取更多路径，后续筛选
            relation_types=relation_types,
        )

        # 计算路径的语义分数
        semantic_paths = []
        semantic_scores = []

        for path in all_paths:
            # 计算路径的语义连贯性
            semantic_score = self._calculate_semantic_coherence(path)

            # 添加语义分数
            path_with_score = (path, semantic_score)
            semantic_paths.append(path_with_score)
            semantic_scores.append(semantic_score)

        # 按语义分数排序
        semantic_paths.sort(key=lambda x: x[1], reverse=True)

        # 提取路径
        top_paths = [path for path, _ in semantic_paths[:max_paths]]

        # 统计信息
        stats = {
            "path_count": len(top_paths),
            "min_length": min((len(p) for p in top_paths), default=0),
            "max_length": max((len(p) for p in top_paths), default=0),
            "avg_length": (
                sum(len(p) for p in top_paths) / max(len(top_paths), 1) if top_paths else 0
            ),
            "min_semantic_score": min(semantic_scores, default=0),
            "max_semantic_score": max(semantic_scores, default=0),
            "avg_semantic_score": (
                sum(semantic_scores) / max(len(semantic_scores), 1) if semantic_scores else 0
            ),
            "method": "semantic_coherence",
        }

        return top_paths, stats

    def _calculate_semantic_coherence(self, path: List[Dict[str, Any]]) -> float:
        """
        计算路径的语义连贯性

        Args:
            path: 路径

        Returns:
            语义连贯性分数 (0-1)
        """
        if not path:
            return 0.0

        # 提取路径中的关系类型
        relation_types = [edge.get("type", "") for edge in path]

        # 计算相邻关系类型的语义一致性
        coherence_scores = []
        for i in range(len(relation_types) - 1):
            # 这里可以使用预先计算的关系类型相似度矩阵
            # 简化起见，使用简单的字符串相似度
            coherence = self._string_similarity(relation_types[i], relation_types[i + 1])
            coherence_scores.append(coherence)

        # 如果路径只有一个关系，返回默认分数
        if not coherence_scores:
            return 0.8

        # 计算平均语义连贯性
        avg_coherence = sum(coherence_scores) / len(coherence_scores)

        # 考虑路径长度的惩罚因子
        length_penalty = math.exp(-0.1 * (len(path) - 1))

        # 最终分数
        final_score = avg_coherence * length_penalty

        return final_score

    def _string_similarity(self, str1: str, str2: str) -> float:
        """
        计算两个字符串的相似度

        使用简单的莱文斯坦距离。

        Args:
            str1: 第一个字符串
            str2: 第二个字符串

        Returns:
            相似度 (0-1)
        """
        if not str1 or not str2:
            return 0.0

        # 计算莱文斯坦距离
        m, n = len(str1), len(str2)
        d = [[0] * (n + 1) for _ in range(m + 1)]

        for i in range(m + 1):
            d[i][0] = i
        for j in range(n + 1):
            d[0][j] = j

        for j in range(1, n + 1):
            for i in range(1, m + 1):
                if str1[i - 1] == str2[j - 1]:
                    d[i][j] = d[i - 1][j - 1]
                else:
                    d[i][j] = min(d[i - 1][j], d[i][j - 1], d[i - 1][j - 1]) + 1

        # 计算相似度
        max_len = max(m, n)
        if max_len == 0:
            return 1.0

        distance = d[m][n]
        similarity = 1.0 - (distance / max_len)

        return similarity

    def _find_statistical_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int,
        max_paths: int,
        relation_types: Optional[List[str]] = None,
    ) -> Tuple[List[List[Dict[str, Any]]], Dict[str, Any]]:
        """
        查找统计路径

        使用关系出现频率来找到统计上显著的路径。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            max_depth: 最大路径深度
            max_paths: 最大路径数量
            relation_types: 关系类型过滤

        Returns:
            (路径列表, 统计信息)
        """
        logger.info(f"查找从 {source_id} 到 {target_id} 的统计路径")

        # 获取所有路径
        all_paths = self.graph_query.find_all_paths(
            source_id=source_id,
            target_id=target_id,
            max_depth=max_depth,
            max_paths=max_paths * 2,  # 获取更多路径，后续筛选
            relation_types=relation_types,
        )

        # 获取关系类型频率
        relation_frequencies = self._get_relation_type_frequencies()

        # 计算路径的统计分数
        statistical_paths = []
        statistical_scores = []

        for path in all_paths:
            # 计算路径的统计显著性
            statistical_score = self._calculate_statistical_significance(path, relation_frequencies)

            # 添加统计分数
            path_with_score = (path, statistical_score)
            statistical_paths.append(path_with_score)
            statistical_scores.append(statistical_score)

        # 按统计分数排序
        statistical_paths.sort(key=lambda x: x[1], reverse=True)

        # 提取路径
        top_paths = [path for path, _ in statistical_paths[:max_paths]]

        # 统计信息
        stats = {
            "path_count": len(top_paths),
            "min_length": min((len(p) for p in top_paths), default=0),
            "max_length": max((len(p) for p in top_paths), default=0),
            "avg_length": (
                sum(len(p) for p in top_paths) / max(len(top_paths), 1) if top_paths else 0
            ),
            "min_statistical_score": min(statistical_scores, default=0),
            "max_statistical_score": max(statistical_scores, default=0),
            "avg_statistical_score": (
                sum(statistical_scores) / max(len(statistical_scores), 1)
                if statistical_scores
                else 0
            ),
            "method": "statistical_significance",
        }

        return top_paths, stats

    def _get_relation_type_frequencies(self) -> Dict[str, float]:
        """
        获取关系类型频率

        计算数据库中各关系类型的出现频率。

        Returns:
            关系类型频率字典 {类型: 频率}
        """
        # 获取关系类型统计
        relation_stats = self.relation_manager.get_relation_type_statistics()

        # 计算总关系数
        total_relations = sum(stats.get("count", 0) for stats in relation_stats.values())

        # 如果没有关系，返回空字典
        if total_relations == 0:
            return {}

        # 计算频率
        frequencies = {}
        for rel_type, stats in relation_stats.items():
            count = stats.get("count", 0)
            frequencies[rel_type] = count / total_relations

        return frequencies

    def _calculate_statistical_significance(
        self, path: List[Dict[str, Any]], relation_frequencies: Dict[str, float]
    ) -> float:
        """
        计算路径的统计显著性

        根据关系类型出现频率计算路径的统计显著性。

        Args:
            path: 路径
            relation_frequencies: 关系类型频率

        Returns:
            统计显著性分数 (0-1)
        """
        if not path or not relation_frequencies:
            return 0.0

        # 提取路径中的关系类型
        relation_types = [edge.get("type", "") for edge in path]

        # 计算路径中关系类型的稀有度（越稀有越显著）
        significance_scores = []
        for rel_type in relation_types:
            # 获取关系类型频率，默认为1.0（最高频率）
            frequency = relation_frequencies.get(rel_type, 1.0)

            # 稀有度 = 1 - 频率（频率越低，稀有度越高）
            rarity = 1.0 - frequency
            significance_scores.append(rarity)

        # 如果没有有效分数，返回默认分数
        if not significance_scores:
            return 0.5

        # 计算平均显著性
        avg_significance = sum(significance_scores) / len(significance_scores)

        # 考虑路径长度的惩罚因子
        length_penalty = math.exp(-0.1 * (len(path) - 1))

        # 最终分数
        final_score = avg_significance * length_penalty

        return final_score

    def clear_cache(self) -> None:
        """清除缓存"""
        self.path_cache.clear()
        logger.info("已清除路径分析缓存")


class ProbabilisticRelationModel:
    """概率关系模型"""

    def __init__(self, relation_manager: RelationManager, config: Dict[str, Any] = None) -> None:
        """
        初始化概率关系模型

        Args:
            relation_manager: 关系管理器
            config: 配置参数
        """
        self.relation_manager = relation_manager
        self.config = config or {}

        # 关系先验概率
        self.relation_priors: Dict[str, float] = {}

        # 条件概率表
        self.conditional_probs: Dict[str, Dict[str, float]] = {}

        # 初始化
        self._initialize_model()

        logger.info("概率关系模型初始化完成")

    def _initialize_model(self) -> None:
        """初始化模型"""
        # 计算关系类型先验概率
        self._calculate_relation_priors()

        # 计算条件概率
        self._calculate_conditional_probabilities()

    def _calculate_relation_priors(self) -> None:
        """计算关系类型先验概率"""
        # 获取关系类型统计
        relation_stats = self.relation_manager.get_relation_type_statistics()

        # 计算总关系数
        total_relations = sum(stats.get("count", 0) for stats in relation_stats.values())

        # 如果没有关系，使用默认值
        if total_relations == 0:
            self.relation_priors = {"default": 1.0}
            return

        # 计算先验概率
        self.relation_priors = {}
        for rel_type, stats in relation_stats.items():
            count = stats.get("count", 0)
            self.relation_priors[rel_type] = count / total_relations

    def _calculate_conditional_probabilities(self) -> None:
        """计算条件概率"""
        # 获取关系共现统计
        relation_cooccurrences = self.relation_manager.get_relation_cooccurrence_statistics()

        # 初始化条件概率表
        self.conditional_probs = {}

        # 对每种关系类型计算条件概率
        for rel_type, cooccurrences in relation_cooccurrences.items():
            # 跳过无共现数据的关系类型
            if not cooccurrences:
                continue

            # 计算总共现次数
            total_cooccurrences = sum(count for _, count in cooccurrences.items())

            # 如果没有共现，跳过
            if total_cooccurrences == 0:
                continue

            # 计算条件概率
            self.conditional_probs[rel_type] = {}
            for other_type, count in cooccurrences.items():
                self.conditional_probs[rel_type][other_type] = count / total_cooccurrences

    def predict_relation_probability(
        self,
        source_type: str,
        target_type: str,
        relation_type: str,
        context_relations: Optional[List[str]] = None,
    ) -> float:
        """
        预测关系概率

        根据实体类型和上下文关系预测特定关系的概率。

        Args:
            source_type: 源实体类型
            target_type: 目标实体类型
            relation_type: 关系类型
            context_relations: 上下文关系类型

        Returns:
            关系概率 (0-1)
        """
        # 获取关系先验概率
        prior = self.relation_priors.get(relation_type, 0.01)

        # 如果没有上下文关系，返回先验概率
        if not context_relations:
            # 考虑实体类型的约束
            type_factor = self._calculate_type_compatibility(
                source_type, target_type, relation_type
            )
            return prior * type_factor

        # 计算上下文关系的条件概率
        context_prob = 1.0
        for ctx_relation in context_relations:
            # 获取条件概率 P(relation_type | ctx_relation)
            if (
                ctx_relation in self.conditional_probs
                and relation_type in self.conditional_probs[ctx_relation]
            ):
                cond_prob = self.conditional_probs[ctx_relation][relation_type]
                # 使用概率乘积
                context_prob *= cond_prob

        # 考虑实体类型的约束
        type_factor = self._calculate_type_compatibility(source_type, target_type, relation_type)

        # 结合先验概率、上下文条件概率和类型约束
        final_prob = prior * context_prob * type_factor

        # 限制在0-1范围内
        return max(0.0, min(1.0, final_prob))

    def _calculate_type_compatibility(
        self, source_type: str, target_type: str, relation_type: str
    ) -> float:
        """
        计算类型兼容性

        检查关系类型与实体类型的兼容性。

        Args:
            source_type: 源实体类型
            target_type: 目标实体类型
            relation_type: 关系类型

        Returns:
            兼容性分数 (0-1)
        """
        # 获取关系类型定义
        relation_def = self.relation_manager.get_relation_type_definition(relation_type)

        # 如果没有定义，返回默认值
        if not relation_def:
            return 0.5

        # 检查源实体类型是否兼容
        source_compatible = True
        if "allowed_source_types" in relation_def:
            allowed_source_types = relation_def["allowed_source_types"]
            if allowed_source_types and source_type not in allowed_source_types:
                source_compatible = False

        # 检查目标实体类型是否兼容
        target_compatible = True
        if "allowed_target_types" in relation_def:
            allowed_target_types = relation_def["allowed_target_types"]
            if allowed_target_types and target_type not in allowed_target_types:
                target_compatible = False

        # 如果源或目标不兼容，返回0
        if not source_compatible or not target_compatible:
            return 0.0

        return 1.0

    def update_model(self) -> None:
        """更新模型"""
        # 重新计算先验概率
        self._calculate_relation_priors()

        # 重新计算条件概率
        self._calculate_conditional_probabilities()

        logger.info("概率关系模型已更新")


class CompletedRelationInferenceEngine(EnhancedRelationInferenceEngine):
    """完善的关系推理引擎"""

    def __init__(
        self,
        relation_manager: RelationManager,
        graph_query: GraphQuery,
        config: Dict[str, Any] = None,
    ):
        """
        初始化完善的关系推理引擎

        Args:
            relation_manager: 关系管理器
            graph_query: 图查询
            config: 配置参数
        """
        super().__init__(relation_manager, graph_query, config)

        # 添加路径分析器
        self.path_analyzer = RelationPathAnalyzer(
            relation_manager=relation_manager,
            graph_query=graph_query,
            config=self.config.get("path_analyzer", {}),
        )

        # 添加概率关系模型
        self.prob_model = ProbabilisticRelationModel(
            relation_manager=relation_manager, config=self.config.get("prob_model", {})
        )

        # 关系权重自适应调整器
        self.adaptive_weights: Dict[str, float] = {}

        # 权重更新历史
        self.weight_update_history: List[Dict[str, Any]] = []

        logger.info("完善的关系推理引擎初始化完成")

    def analyze_relation_paths(
        self,
        source_id: str,
        target_id: str,
        method: PathAnalysisMethod = PathAnalysisMethod.SEMANTIC_PATHS,
        max_depth: int = 3,
        max_paths: int = 10,
        relation_types: Optional[List[str]] = None,
    ) -> PathAnalysisResult:
        """
        分析关系路径

        分析两个实体之间的关系路径。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            method: 路径分析方法
            max_depth: 最大路径深度
            max_paths: 最大路径数量
            relation_types: 关系类型过滤

        Returns:
            路径分析结果
        """
        return self.path_analyzer.analyze_paths(
            source_id=source_id,
            target_id=target_id,
            method=method,
            max_depth=max_depth,
            max_paths=max_paths,
            relation_types=relation_types,
        )

    def predict_relation_probability(
        self,
        source_id: str,
        target_id: str,
        relation_type: str,
        context_relations: Optional[List[str]] = None,
    ) -> float:
        """
        预测关系概率

        预测两个实体之间存在特定关系的概率。

        Args:
            source_id: 源实体ID
            target_id: 目标实体ID
            relation_type: 关系类型
            context_relations: 上下文关系类型

        Returns:
            关系概率 (0-1)
        """
        # 获取实体
        source_entity = self.relation_manager.get_entity(source_id)
        target_entity = self.relation_manager.get_entity(target_id)

        # 如果实体不存在，返回0
        if not source_entity or not target_entity:
            return 0.0

        # 获取实体类型
        source_type = source_entity.entity_type
        target_type = target_entity.entity_type

        # 使用概率模型预测
        return self.prob_model.predict_relation_probability(
            source_type=source_type,
            target_type=target_type,
            relation_type=relation_type,
            context_relations=context_relations,
        )

    def update_relation_weight(
        self, relation_type: str, weight_adjustment: float, reason: str = ""
    ) -> None:
        """
        更新关系权重

        调整特定关系类型的权重。

        Args:
            relation_type: 关系类型
            weight_adjustment: 权重调整值
            reason: 调整原因
        """
        # 获取当前权重
        current_weight = self.adaptive_weights.get(relation_type, 1.0)

        # 计算新权重
        new_weight = current_weight + weight_adjustment

        # 限制在有效范围内
        new_weight = max(0.1, min(10.0, new_weight))

        # 更新权重
        self.adaptive_weights[relation_type] = new_weight

        # 记录更新历史
        update_record = {
            "relation_type": relation_type,
            "old_weight": current_weight,
            "new_weight": new_weight,
            "adjustment": weight_adjustment,
            "reason": reason,
            "timestamp": time.time(),
        }
        self.weight_update_history.append(update_record)

        logger.info(f"已更新关系 {relation_type} 的权重: {current_weight} -> {new_weight}")

    def optimize_weights(self) -> None:
        """
        优化权重

        根据推理结果反馈优化关系权重。
        """
        # 获取模型性能指标
        performance_metrics = self.get_performance_metrics()

        # 如果没有足够的指标，跳过优化
        if not performance_metrics or "relation_performance" not in performance_metrics:
            logger.info("没有足够的性能指标用于优化权重")
            return

        # 获取关系性能指标
        relation_performance = performance_metrics["relation_performance"]

        # 对每种关系类型进行权重优化
        for rel_type, metrics in relation_performance.items():
            # 获取准确率
            precision = metrics.get("precision", 0.0)

            # 如果准确率低于阈值，减少权重
            if precision < 0.6:
                self.update_relation_weight(
                    relation_type=rel_type, weight_adjustment=-0.1, reason="低准确率"
                )
            # 如果准确率高于阈值，增加权重
            elif precision > 0.8:
                self.update_relation_weight(
                    relation_type=rel_type, weight_adjustment=0.05, reason="高准确率"
                )

        logger.info("已完成权重优化")

    def get_performance_metrics(self) -> Dict[str, Any]:
        """
        获取性能指标

        Returns:
            性能指标
        """
        # 基本指标
        metrics = super().get_performance_metrics()

        # 添加关系权重指标
        metrics["adaptive_weights"] = self.adaptive_weights
        metrics["weight_updates"] = len(self.weight_update_history)

        # 添加路径分析指标
        metrics["path_analyzer"] = {"cache_size": len(self.path_analyzer.path_cache)}

        return metrics

    def get_advanced_statistics(self) -> Dict[str, Any]:
        """
        获取高级统计信息

        Returns:
            统计信息
        """
        # 获取基本统计信息
        stats = super().get_stats()

        # 添加路径分析统计
        path_analytics = {
            "cache_hit_rate": self.stats.get("path_cache_hits", 0)
            / max(self.stats.get("path_cache_attempts", 1), 1),
            "avg_path_length": self.stats.get("total_path_length", 0)
            / max(self.stats.get("path_count", 1), 1),
            "path_analysis_count": self.stats.get("path_analysis_count", 0),
        }

        # 添加概率模型统计
        prob_model_stats = {
            "avg_prediction_confidence": self.stats.get("total_probability", 0)
            / max(self.stats.get("probability_count", 1), 1),
            "prediction_count": self.stats.get("probability_count", 0),
        }

        # 添加权重调整统计
        weight_adjustment_stats = {
            "total_adjustments": len(self.weight_update_history),
            "positive_adjustments": sum(
                1 for update in self.weight_update_history if update["adjustment"] > 0
            ),
            "negative_adjustments": sum(
                1 for update in self.weight_update_history if update["adjustment"] < 0
            ),
            "avg_adjustment": sum(update["adjustment"] for update in self.weight_update_history)
            / max(len(self.weight_update_history), 1),
        }

        # 合并统计信息
        advanced_stats = {
            **stats,
            "path_analytics": path_analytics,
            "probability_model": prob_model_stats,
            "weight_adjustments": weight_adjustment_stats,
        }

        return advanced_stats

    def close(self) -> None:
        """关闭引擎"""
        # 清除缓存
        self.path_analyzer.clear_cache()

        # 调用父类的关闭方法
        super().close()


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建关系管理器和图查询
    relation_manager = RelationManager()
    graph_query = GraphQuery(relation_manager=relation_manager)

    # 创建完善的关系推理引擎
    engine = CompletedRelationInferenceEngine(
        relation_manager=relation_manager, graph_query=graph_query
    )

    # 分析路径
    result = engine.analyze_relation_paths(
        source_id="entity1", target_id="entity2", method=PathAnalysisMethod.SEMANTIC_PATHS
    )

    print(f"发现 {len(result.paths)} 条路径，方法: {result.method.value}")

    # 预测关系概率
    prob = engine.predict_relation_probability(
        source_id="entity1", target_id="entity2", relation_type="has_vulnerability"
    )

    print(f"关系概率: {prob:.4f}")

    # 关闭引擎
    engine.close()
