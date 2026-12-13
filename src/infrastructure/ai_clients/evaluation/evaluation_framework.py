"""
评估框架模块
----------

定义评估 AI 输出的基础结构和接口。
"""

import logging
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union


# 配置日志
logger = logging.getLogger(__name__)


class EvaluationCriterion(Enum):
    """评估标准类型"""

    STRUCTURE = "structure"
    """结构完整性和格式正确性"""

    ACCURACY = "accuracy"
    """内容准确性"""

    COMPLETENESS = "completeness"
    """内容完整性"""

    CONSISTENCY = "consistency"
    """内部一致性"""

    RELEVANCE = "relevance"
    """与任务相关性"""

    COHERENCE = "coherence"
    """逻辑连贯性"""

    CONCISENESS = "conciseness"
    """简洁性"""

    READABILITY = "readability"
    """可读性"""

    ACTIONABILITY = "actionability"
    """可操作性"""

    OVERALL = "overall"
    """整体质量"""


class EvaluationMetric(Enum):
    """评估指标类型"""

    SCORE = "score"
    """得分 (0-1)"""

    PERCENTAGE = "percentage"
    """百分比 (0-100%)"""

    PASS_FAIL = "pass_fail"
    """通过/失败"""

    LIKERT_5 = "likert_5"
    """5点李克特量表 (1-5)"""

    COUNT = "count"
    """计数"""

    CUSTOM = "custom"
    """自定义指标"""


@dataclass
class EvaluationResult:
    """评估结果"""

    evaluator_id: str
    """评估器ID"""

    evaluator_name: str
    """评估器名称"""

    content_id: str
    """被评估内容ID"""

    criterion: EvaluationCriterion
    """评估标准"""

    score: float
    """评分 (通常为0-1)"""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    """结果唯一标识符"""

    metric: EvaluationMetric = EvaluationMetric.SCORE
    """使用的评估指标"""

    details: Dict[str, Any] = field(default_factory=dict)
    """详细评估信息"""

    issues: List[str] = field(default_factory=list)
    """发现的问题"""

    suggestions: List[str] = field(default_factory=list)
    """改进建议"""

    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    """评估时间"""

    @property
    def passed(self) -> bool:
        """
        是否通过评估 (分数 >= 0.7 视为通过)

        Returns:
            是否通过
        """
        return self.score >= 0.7

    def to_dict(self) -> Dict[str, Any]:
        """
        转换为字典

        Returns:
            结果字典
        """
        return {
            "id": self.id,
            "evaluator_id": self.evaluator_id,
            "evaluator_name": self.evaluator_name,
            "content_id": self.content_id,
            "criterion": self.criterion.value,
            "score": self.score,
            "metric": self.metric.value,
            "passed": self.passed,
            "details": self.details,
            "issues": self.issues,
            "suggestions": self.suggestions,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvaluationResult":
        """
        从字典创建评估结果

        Args:
            data: 结果字典

        Returns:
            评估结果对象
        """
        # 处理枚举类型
        criterion_value = data.get("criterion", "overall")
        try:
            criterion = EvaluationCriterion(criterion_value)
        except ValueError:
            criterion = EvaluationCriterion.OVERALL

        metric_value = data.get("metric", "score")
        try:
            metric = EvaluationMetric(metric_value)
        except ValueError:
            metric = EvaluationMetric.SCORE

        # 创建结果对象
        result = cls(
            id=data.get("id", str(uuid.uuid4())),
            evaluator_id=data["evaluator_id"],
            evaluator_name=data["evaluator_name"],
            content_id=data["content_id"],
            criterion=criterion,
            score=data["score"],
            metric=metric,
            details=data.get("details", {}),
            issues=data.get("issues", []),
            suggestions=data.get("suggestions", []),
            timestamp=data.get("timestamp", datetime.now().isoformat()),
        )

        return result


class BaseEvaluator(ABC):
    """评估器基类"""

    def __init__(
        self, evaluator_id: str, name: str, description: str, criteria: List[EvaluationCriterion]
    ):
        """
        初始化评估器

        Args:
            evaluator_id: 评估器ID
            name: 评估器名称
            description: 评估器描述
            criteria: 支持的评估标准列表
        """
        self.id = evaluator_id
        self.name = name
        self.description = description
        self.criteria = criteria

    @abstractmethod
    def evaluate(
        self,
        content: Any,
        context: Optional[Dict[str, Any]] = None,
        criterion: Optional[EvaluationCriterion] = None,
    ) -> Union[EvaluationResult, List[EvaluationResult]]:
        """
        评估内容

        Args:
            content: 待评估内容
            context: 评估上下文（可选）
            criterion: 使用的评估标准（可选，默认评估所有支持的标准）

        Returns:
            评估结果或结果列表
        """
        pass

    def is_criterion_supported(self, criterion: EvaluationCriterion) -> bool:
        """
        检查是否支持指定的评估标准

        Args:
            criterion: 评估标准

        Returns:
            是否支持
        """
        return criterion in self.criteria

    def get_metadata(self) -> Dict[str, Any]:
        """
        获取评估器元数据

        Returns:
            元数据字典
        """
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "criteria": [c.value for c in self.criteria],
        }


class CompoundEvaluator(BaseEvaluator):
    """组合评估器，聚合多个评估器的结果"""

    def __init__(
        self,
        evaluator_id: str,
        name: str,
        description: str,
        evaluators: List[BaseEvaluator],
        weights: Optional[Dict[str, float]] = None,
    ):
        """
        初始化组合评估器

        Args:
            evaluator_id: 评估器ID
            name: 评估器名称
            description: 评估器描述
            evaluators: 子评估器列表
            weights: 各评估器权重（可选，默认平均权重）
        """
        # 汇总所有子评估器支持的标准
        all_criteria = set()
        for evaluator in evaluators:
            all_criteria.update(evaluator.criteria)

        super().__init__(
            evaluator_id=evaluator_id,
            name=name,
            description=description,
            criteria=list(all_criteria),
        )

        self.evaluators = evaluators

        # 初始化权重
        self.weights = weights or {}
        if not self.weights:
            # 设置默认权重
            weight = 1.0 / len(evaluators)
            self.weights = {evaluator.id: weight for evaluator in evaluators}

    def evaluate(
        self,
        content: Any,
        context: Optional[Dict[str, Any]] = None,
        criterion: Optional[EvaluationCriterion] = None,
    ) -> List[EvaluationResult]:
        """
        使用所有子评估器评估内容

        Args:
            content: 待评估内容
            context: 评估上下文（可选）
            criterion: 使用的评估标准（可选）

        Returns:
            评估结果列表
        """
        results = []

        # 使用每个子评估器进行评估
        for evaluator in self.evaluators:
            # 如果指定了标准，检查评估器是否支持
            if criterion and not evaluator.is_criterion_supported(criterion):
                continue

            try:
                # 执行评估
                evaluator_results = evaluator.evaluate(content, context, criterion)

                # 处理单个结果或结果列表
                if isinstance(evaluator_results, list):
                    results.extend(evaluator_results)
                else:
                    results.append(evaluator_results)

            except Exception as e:
                logger.error(f"评估器 {evaluator.name} 执行失败: {e}")

        # 如果需要整体评分，可以在这里计算加权平均分
        if criterion == EvaluationCriterion.OVERALL or criterion is None:
            self._add_overall_score(results, content)

        return results

    def _add_overall_score(self, results: List[EvaluationResult], content_id: str) -> None:
        """
        添加整体评分结果

        Args:
            results: 现有结果列表
            content_id: 内容ID
        """
        # 按评估器ID分组
        results_by_evaluator = {}
        for result in results:
            if result.evaluator_id not in results_by_evaluator:
                results_by_evaluator[result.evaluator_id] = []
            results_by_evaluator[result.evaluator_id].append(result)

        # 计算每个评估器的平均分
        evaluator_scores = {}
        for evaluator_id, evaluator_results in results_by_evaluator.items():
            scores = [r.score for r in evaluator_results]
            if scores:
                evaluator_scores[evaluator_id] = sum(scores) / len(scores)

        # 计算加权平均分
        total_weight = 0
        weighted_score = 0

        for evaluator_id, score in evaluator_scores.items():
            weight = self.weights.get(evaluator_id, 1.0)
            weighted_score += score * weight
            total_weight += weight

        if total_weight > 0:
            final_score = weighted_score / total_weight
        else:
            final_score = 0

        # 创建整体评分结果
        overall_result = EvaluationResult(
            evaluator_id=self.id,
            evaluator_name=self.name,
            content_id=content_id,
            criterion=EvaluationCriterion.OVERALL,
            score=final_score,
            details={
                "evaluator_scores": evaluator_scores,
                "weights": self.weights,
                "component_results": [r.id for r in results],
            },
        )

        results.append(overall_result)


# 向后兼容别名 — tuning_manager 通过此名称引用
EvaluationFramework = CompoundEvaluator
