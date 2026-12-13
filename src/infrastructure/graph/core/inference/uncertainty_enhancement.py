"""
不确定性处理增强模块

为UncertaintyHandler提供扩展功能，增强知识图谱推理的不确定性处理能力，
支持复合不确定性模型、可视化、敏感性分析和可解释性增强。
"""

import json
import logging
import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from .inference_engine import InferenceResult
from .uncertainty import UncertaintyHandler, UncertaintyModel


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class SensitivityAnalysisResult:
    """敏感性分析结果"""

    parameter: str  # 参数名
    base_value: float  # 基准值
    base_confidence: float  # 基准置信度
    variations: Dict[float, float] = field(default_factory=dict)  # 变化值 -> 置信度
    sensitivity: float = 0.0  # 敏感度
    description: str = ""  # 描述


@dataclass
class UncertaintyVisualizationData:
    """不确定性可视化数据"""

    model: str  # 模型名称
    confidence: float  # 置信度
    uncertainty_range: Tuple[float, float]  # 不确定性范围（下限，上限）
    distribution: List[Tuple[float, float]] = field(default_factory=list)  # 分布数据点（x, y）
    distribution_type: str = "none"  # 分布类型
    additional_metrics: Dict[str, float] = field(default_factory=dict)  # 附加指标


class CompositeUncertaintyModel(StrEnum):
    """复合不确定性模型枚举"""

    WEIGHTED_AVERAGE = "weighted_average"  # 加权平均
    SEQUENTIAL = "sequential"  # 序列应用
    BAYESIAN_ENTROPY = "bayesian_entropy"  # 贝叶斯熵模型
    EVIDENCE_FUZZY = "evidence_fuzzy"  # 证据模糊模型
    ADAPTIVE = "adaptive"  # 自适应模型


class EnhancedUncertaintyHandler:
    """
    增强型不确定性处理器

    扩展基本不确定性处理器，提供复合模型、可视化、敏感性分析和可解释性增强。
    """

    def __init__(self, base_handler: UncertaintyHandler, config: Dict[str, Any] = None) -> None:
        """
        初始化增强型不确定性处理器

        Args:
            base_handler: 基础不确定性处理器
            config: 配置参数
        """
        self.base_handler = base_handler
        self.config = config or {}

        # 获取默认复合模型
        self.default_composite_model = CompositeUncertaintyModel(
            self.config.get(
                "default_composite_model", CompositeUncertaintyModel.WEIGHTED_AVERAGE.value
            )
        )

        # 初始化复合模型权重
        self.model_weights = {
            UncertaintyModel.BAYESIAN: self.config.get("bayesian_weight", 1.0),
            UncertaintyModel.PROBABILITY: self.config.get("probability_weight", 0.8),
            UncertaintyModel.FUZZY: self.config.get("fuzzy_weight", 0.7),
            UncertaintyModel.EVIDENCE: self.config.get("evidence_weight", 0.9),
            UncertaintyModel.ENTROPY: self.config.get("entropy_weight", 0.6),
        }

        # 初始化序列模型顺序
        self.sequential_order = self.config.get(
            "sequential_order",
            [UncertaintyModel.BAYESIAN, UncertaintyModel.EVIDENCE, UncertaintyModel.ENTROPY],
        )

        # 自适应模型参数
        self.adaptive_thresholds = self.config.get(
            "adaptive_thresholds",
            {
                "evidence_count_high": 5,  # 高证据数阈值
                "evidence_count_low": 2,  # 低证据数阈值
                "complexity_high": 0.7,  # 高复杂度阈值
                "complexity_low": 0.3,  # 低复杂度阈值
            },
        )

        logger.info(
            f"增强型不确定性处理器初始化完成，默认复合模型: {self.default_composite_model.value}"
        )

    def apply_composite_model(
        self, result: InferenceResult, composite_model: Optional[CompositeUncertaintyModel] = None
    ) -> InferenceResult:
        """
        应用复合不确定性模型

        Args:
            result: 推理结果
            composite_model: 复合不确定性模型

        Returns:
            处理后的推理结果
        """
        # 使用指定复合模型或默认复合模型
        model = composite_model or self.default_composite_model

        try:
            # 应用复合模型
            if model == CompositeUncertaintyModel.WEIGHTED_AVERAGE:
                self._apply_weighted_average(result)
            elif model == CompositeUncertaintyModel.SEQUENTIAL:
                self._apply_sequential(result)
            elif model == CompositeUncertaintyModel.BAYESIAN_ENTROPY:
                self._apply_bayesian_entropy(result)
            elif model == CompositeUncertaintyModel.EVIDENCE_FUZZY:
                self._apply_evidence_fuzzy(result)
            elif model == CompositeUncertaintyModel.ADAPTIVE:
                self._apply_adaptive(result)
            else:
                logger.warning(f"未知的复合不确定性模型: {model}")

            # 添加复合模型信息
            if not hasattr(result, "uncertainty_info"):
                result.uncertainty_info = {}

            if "composite" not in result.uncertainty_info:
                result.uncertainty_info["composite"] = {}

            result.uncertainty_info["composite"]["model"] = model.value

            return result

        except Exception as e:
            logger.error(f"应用复合不确定性模型 {model.value} 时出错: {e}")
            return result

    def _apply_weighted_average(self, result: InferenceResult) -> None:
        """
        应用加权平均复合模型

        对多个基础不确定性模型的结果进行加权平均。

        Args:
            result: 推理结果
        """
        # 备份原始置信度
        original_confidence = result.confidence

        # 应用所有基础模型并收集结果
        confidences = {}
        weights = {}
        total_weight = 0.0

        for model in UncertaintyModel:
            # 获取模型权重
            weight = self.model_weights.get(model, 0.0)

            # 如果权重为0，跳过
            if weight <= 0.0:
                continue

            # 复制推理结果
            model_result = InferenceResult(
                conclusion=result.conclusion,
                confidence=original_confidence,
                evidence=result.evidence,
                explanation=result.explanation,
                inference_type=result.inference_type,
            )

            # 应用基础模型
            model_result = self.base_handler.process_result(model_result, model)

            # 收集置信度和权重
            confidences[model.value] = model_result.confidence
            weights[model.value] = weight
            total_weight += weight

        # 计算加权平均置信度
        if total_weight > 0:
            weighted_confidence = (
                sum(confidences[m] * weights[m] for m in confidences) / total_weight
            )

            # 更新推理结果
            result.confidence = weighted_confidence

            # 添加复合模型详细信息
            if not hasattr(result, "uncertainty_info"):
                result.uncertainty_info = {}

            if "composite" not in result.uncertainty_info:
                result.uncertainty_info["composite"] = {}

            result.uncertainty_info["composite"]["model_type"] = "weighted_average"
            result.uncertainty_info["composite"]["confidences"] = confidences
            result.uncertainty_info["composite"]["weights"] = weights
            result.uncertainty_info["composite"]["total_weight"] = total_weight

            logger.debug(
                f"加权平均复合模型已应用: 原始置信度={original_confidence}, 加权平均置信度={weighted_confidence}"
            )

    def _apply_sequential(self, result: InferenceResult) -> None:
        """
        应用序列复合模型

        按顺序应用多个基础不确定性模型。

        Args:
            result: 推理结果
        """
        # 备份原始置信度
        original_confidence = result.confidence

        # 记录序列应用的置信度变化
        confidence_sequence = [original_confidence]

        # 按顺序应用模型
        for model in self.sequential_order:
            # 应用基础模型
            result = self.base_handler.process_result(result, model)

            # 记录置信度
            confidence_sequence.append(result.confidence)

        # 添加序列模型详细信息
        if not hasattr(result, "uncertainty_info"):
            result.uncertainty_info = {}

        if "composite" not in result.uncertainty_info:
            result.uncertainty_info["composite"] = {}

        result.uncertainty_info["composite"]["model_type"] = "sequential"
        result.uncertainty_info["composite"]["sequence_order"] = [
            m.value for m in self.sequential_order
        ]
        result.uncertainty_info["composite"]["confidence_sequence"] = confidence_sequence

        logger.debug(f"序列复合模型已应用: 置信度序列={confidence_sequence}")

    def _apply_bayesian_entropy(self, result: InferenceResult) -> None:
        """
        应用贝叶斯熵复合模型

        结合贝叶斯模型和熵模型的优势。

        Args:
            result: 推理结果
        """
        # 备份原始置信度
        original_confidence = result.confidence

        # 复制推理结果，用于贝叶斯模型
        bayesian_result = InferenceResult(
            conclusion=result.conclusion,
            confidence=original_confidence,
            evidence=result.evidence,
            explanation=result.explanation,
            inference_type=result.inference_type,
        )

        # 应用贝叶斯模型
        bayesian_result = self.base_handler.process_result(
            bayesian_result, UncertaintyModel.BAYESIAN
        )

        # 复制推理结果，用于熵模型
        entropy_result = InferenceResult(
            conclusion=result.conclusion,
            confidence=original_confidence,
            evidence=result.evidence,
            explanation=result.explanation,
            inference_type=result.inference_type,
        )

        # 应用熵模型
        entropy_result = self.base_handler.process_result(entropy_result, UncertaintyModel.ENTROPY)

        # 获取贝叶斯参数
        if (
            hasattr(bayesian_result, "uncertainty_info")
            and "bayesian" in bayesian_result.uncertainty_info
        ):
            bayesian_info = bayesian_result.uncertainty_info["bayesian"]
            posterior_alpha = bayesian_info.get("posterior_alpha", 1.0)
            posterior_beta = bayesian_info.get("posterior_beta", 1.0)

            # 计算贝叶斯分布的信息熵
            # Beta分布的信息熵公式（近似）
            bayes_entropy = (
                math.log(posterior_alpha + posterior_beta)
                - 0.5 / posterior_alpha
                - 0.5 / posterior_beta
            )
            bayes_entropy = max(0.0, min(1.0, bayes_entropy))  # 标准化
        else:
            # 如果没有贝叶斯信息，使用默认熵值
            bayes_entropy = 0.5

        # 获取熵模型信息
        if (
            hasattr(entropy_result, "uncertainty_info")
            and "entropy" in entropy_result.uncertainty_info
        ):
            entropy_info = entropy_result.uncertainty_info["entropy"]
            model_entropy = entropy_info.get("combined_entropy", 0.5)
        else:
            # 如果没有熵信息，使用默认熵值
            model_entropy = 0.5

        # 计算贝叶斯熵复合模型的置信度
        # 权重参数
        alpha = self.config.get("bayesian_entropy_alpha", 0.7)  # 贝叶斯权重
        beta = self.config.get("bayesian_entropy_beta", 0.3)  # 熵权重

        # 贝叶斯置信度
        bayesian_confidence = bayesian_result.confidence

        # 从熵计算置信度（熵越高，置信度越低）
        entropy_confidence = 1.0 - model_entropy

        # 计算复合置信度
        composite_confidence = (alpha * bayesian_confidence + beta * entropy_confidence) / (
            alpha + beta
        )

        # 不确定性度量（结合两个模型的熵）
        uncertainty = (alpha * bayes_entropy + beta * model_entropy) / (alpha + beta)

        # 更新推理结果
        result.confidence = composite_confidence

        # 添加复合模型详细信息
        if not hasattr(result, "uncertainty_info"):
            result.uncertainty_info = {}

        if "composite" not in result.uncertainty_info:
            result.uncertainty_info["composite"] = {}

        result.uncertainty_info["composite"]["model_type"] = "bayesian_entropy"
        result.uncertainty_info["composite"]["bayesian_confidence"] = bayesian_confidence
        result.uncertainty_info["composite"]["entropy_confidence"] = entropy_confidence
        result.uncertainty_info["composite"]["bayes_entropy"] = bayes_entropy
        result.uncertainty_info["composite"]["model_entropy"] = model_entropy
        result.uncertainty_info["composite"]["combined_uncertainty"] = uncertainty
        result.uncertainty_info["composite"]["alpha"] = alpha
        result.uncertainty_info["composite"]["beta"] = beta

        logger.debug(
            f"贝叶斯熵复合模型已应用: 贝叶斯置信度={bayesian_confidence}, 熵置信度={entropy_confidence}, 复合置信度={composite_confidence}"
        )

    def _apply_evidence_fuzzy(self, result: InferenceResult) -> None:
        """
        应用证据模糊复合模型

        结合证据理论和模糊逻辑的优势。

        Args:
            result: 推理结果
        """
        # 备份原始置信度
        original_confidence = result.confidence

        # 复制推理结果，用于证据模型
        evidence_result = InferenceResult(
            conclusion=result.conclusion,
            confidence=original_confidence,
            evidence=result.evidence,
            explanation=result.explanation,
            inference_type=result.inference_type,
        )

        # 应用证据模型
        evidence_result = self.base_handler.process_result(
            evidence_result, UncertaintyModel.EVIDENCE
        )

        # 复制推理结果，用于模糊模型
        fuzzy_result = InferenceResult(
            conclusion=result.conclusion,
            confidence=original_confidence,
            evidence=result.evidence,
            explanation=result.explanation,
            inference_type=result.inference_type,
        )

        # 应用模糊模型
        fuzzy_result = self.base_handler.process_result(fuzzy_result, UncertaintyModel.FUZZY)

        # 获取证据信息
        if (
            hasattr(evidence_result, "uncertainty_info")
            and "evidence" in evidence_result.uncertainty_info
        ):
            evidence_info = evidence_result.uncertainty_info["evidence"]
            belief = evidence_info.get("belief", 0.5)
            plausibility = evidence_info.get("plausibility", 0.7)
            uncertainty_interval = evidence_info.get("uncertainty_interval", 0.2)
        else:
            # 如果没有证据信息，使用默认值
            belief = 0.5
            plausibility = 0.7
            uncertainty_interval = 0.2

        # 获取模糊信息
        if hasattr(fuzzy_result, "uncertainty_info") and "fuzzy" in fuzzy_result.uncertainty_info:
            fuzzy_info = fuzzy_result.uncertainty_info["fuzzy"]
            membership = fuzzy_info.get("fuzzy_result", 0.6)
        else:
            # 如果没有模糊信息，使用默认值
            membership = 0.6

        # 计算证据模糊复合模型的置信度
        # 证据理论中，belief ≤ probability ≤ plausibility
        # 我们可以使用模糊隶属度来确定probability在区间[belief, plausibility]中的位置

        # 确定probability在区间中的位置
        # 如果membership = 0，则probability = belief
        # 如果membership = 1，则probability = plausibility
        probability = belief + membership * (plausibility - belief)

        # 计算复合置信度
        # 权重参数
        alpha = self.config.get("evidence_fuzzy_alpha", 0.6)  # 证据权重
        beta = self.config.get("evidence_fuzzy_beta", 0.4)  # 模糊权重

        composite_confidence = (alpha * probability + beta * membership) / (alpha + beta)

        # 更新推理结果
        result.confidence = composite_confidence

        # 添加复合模型详细信息
        if not hasattr(result, "uncertainty_info"):
            result.uncertainty_info = {}

        if "composite" not in result.uncertainty_info:
            result.uncertainty_info["composite"] = {}

        result.uncertainty_info["composite"]["model_type"] = "evidence_fuzzy"
        result.uncertainty_info["composite"]["belief"] = belief
        result.uncertainty_info["composite"]["plausibility"] = plausibility
        result.uncertainty_info["composite"]["uncertainty_interval"] = uncertainty_interval
        result.uncertainty_info["composite"]["membership"] = membership
        result.uncertainty_info["composite"]["probability"] = probability
        result.uncertainty_info["composite"]["alpha"] = alpha
        result.uncertainty_info["composite"]["beta"] = beta

        logger.debug(
            f"证据模糊复合模型已应用: 证据probability={probability}, 模糊membership={membership}, 复合置信度={composite_confidence}"
        )

    def _apply_adaptive(self, result: InferenceResult) -> None:
        """
        应用自适应复合模型

        根据推理结果的特性自动选择最合适的不确定性模型。

        Args:
            result: 推理结果
        """
        # 备份原始置信度
        original_confidence = result.confidence

        # 分析推理结果特性
        evidence_count = len(result.evidence)

        # 估计推理复杂度
        # 可以根据推理类型、结论结构等估计
        complexity = 0.5  # 默认中等复杂度

        if result.inference_type:
            # 根据推理类型调整复杂度
            if "transitive" in result.inference_type:
                complexity = 0.3  # 传递推理比较简单
            elif "relation" in result.inference_type:
                complexity = 0.4  # 关系推理
            elif "rule" in result.inference_type:
                complexity = 0.6  # 规则推理较复杂
            elif "cross_domain" in result.inference_type:
                complexity = 0.8  # 跨领域推理很复杂

        # 获取阈值
        evidence_count_high = self.adaptive_thresholds.get("evidence_count_high", 5)
        evidence_count_low = self.adaptive_thresholds.get("evidence_count_low", 2)
        complexity_high = self.adaptive_thresholds.get("complexity_high", 0.7)
        complexity_low = self.adaptive_thresholds.get("complexity_low", 0.3)

        # 根据特性选择合适的模型
        selected_model = None

        if evidence_count > evidence_count_high and complexity > complexity_high:
            # 大量证据和高复杂度：使用证据模型
            selected_model = UncertaintyModel.EVIDENCE
        elif evidence_count > evidence_count_high and complexity <= complexity_high:
            # 大量证据和中低复杂度：使用贝叶斯模型
            selected_model = UncertaintyModel.BAYESIAN
        elif evidence_count <= evidence_count_high and complexity > complexity_high:
            # 中低证据量和高复杂度：使用熵模型
            selected_model = UncertaintyModel.ENTROPY
        elif evidence_count <= evidence_count_low and complexity <= complexity_low:
            # 低证据量和低复杂度：使用概率模型
            selected_model = UncertaintyModel.PROBABILITY
        else:
            # 其他情况：使用模糊模型
            selected_model = UncertaintyModel.FUZZY

        # 应用选择的模型
        model_result = self.base_handler.process_result(result, selected_model)

        # 更新推理结果（由于process_result直接修改result，这里不需要额外更新）

        # 添加自适应模型详细信息
        if not hasattr(result, "uncertainty_info"):
            result.uncertainty_info = {}

        if "composite" not in result.uncertainty_info:
            result.uncertainty_info["composite"] = {}

        result.uncertainty_info["composite"]["model_type"] = "adaptive"
        result.uncertainty_info["composite"]["selected_model"] = selected_model.value
        result.uncertainty_info["composite"]["evidence_count"] = evidence_count
        result.uncertainty_info["composite"]["complexity"] = complexity
        result.uncertainty_info["composite"]["thresholds"] = self.adaptive_thresholds

        logger.debug(
            f"自适应复合模型已应用: 证据数量={evidence_count}, 复杂度={complexity}, 选择模型={selected_model.value}"
        )

    def perform_sensitivity_analysis(
        self, result: InferenceResult, parameters: List[str] = None, variations: List[float] = None
    ) -> Dict[str, SensitivityAnalysisResult]:
        """
        执行敏感性分析

        分析不同参数对置信度的影响。

        Args:
            result: 推理结果
            parameters: 要分析的参数列表
            variations: 变化量列表

        Returns:
            敏感性分析结果
        """
        # 备份原始置信度
        original_confidence = result.confidence

        # 确定要分析的参数
        if not parameters:
            # 默认分析的参数
            if hasattr(result, "uncertainty_info") and "model" in result.uncertainty_info:
                model = result.uncertainty_info["model"]

                if model == UncertaintyModel.BAYESIAN.value:
                    parameters = ["prior_alpha", "prior_beta", "evidence_discount"]
                elif model == UncertaintyModel.PROBABILITY.value:
                    parameters = ["rule_reliability", "joint_method"]
                elif model == UncertaintyModel.FUZZY.value:
                    parameters = ["rule_membership", "t_norm"]
                elif model == UncertaintyModel.EVIDENCE.value:
                    parameters = ["rule_belief", "rule_plausibility", "confidence_method"]
                elif model == UncertaintyModel.ENTROPY.value:
                    parameters = ["rule_weight", "evidence_weight", "alpha", "beta"]
                else:
                    parameters = []

        # 确定变化量
        if not variations:
            variations = [-0.2, -0.1, -0.05, 0.05, 0.1, 0.2]

        # 存储分析结果
        results = {}

        # 对每个参数执行敏感性分析
        for param in parameters:
            # 获取参数基准值
            base_value = self._get_parameter_value(result, param)

            if base_value is None:
                continue

            # 创建敏感性分析结果
            sensitivity_result = SensitivityAnalysisResult(
                parameter=param, base_value=base_value, base_confidence=original_confidence
            )

            # 对每个变化量测试参数影响
            for variation in variations:
                # 计算新参数值
                new_value = base_value * (1 + variation)

                # 限制参数范围（确保合理的参数值）
                new_value = max(0.01, min(0.99, new_value))

                # 复制推理结果
                test_result = InferenceResult(
                    conclusion=result.conclusion,
                    confidence=original_confidence,
                    evidence=result.evidence,
                    explanation=result.explanation,
                    inference_type=result.inference_type,
                )

                # 修改参数
                self._set_parameter_value(test_result, param, new_value)

                # 重新应用不确定性模型
                self._reapply_uncertainty_model(test_result)

                # 记录结果
                sensitivity_result.variations[new_value] = test_result.confidence

            # 计算敏感度
            # 敏感度 = 置信度变化最大值 / 参数变化比例
            max_change = max(
                abs(conf - original_confidence) for conf in sensitivity_result.variations.values()
            )
            max_variation = max(abs(var) for var in variations)

            if max_variation > 0:
                sensitivity_result.sensitivity = max_change / max_variation

            # 生成描述
            sensitivity_result.description = self._generate_sensitivity_description(
                sensitivity_result
            )

            # 存储结果
            results[param] = sensitivity_result

        return results

    def _get_parameter_value(self, result: InferenceResult, param: str) -> Optional[float]:
        """
        获取参数值

        Args:
            result: 推理结果
            param: 参数名

        Returns:
            参数值
        """
        if not hasattr(result, "uncertainty_info"):
            return None

        # 获取模型
        model = result.uncertainty_info.get("model")

        if not model:
            return None

        # 根据模型获取参数
        model_info = result.uncertainty_info.get(model)

        if not model_info:
            return None

        # 返回参数值
        return model_info.get(param)

    def _set_parameter_value(self, result: InferenceResult, param: str, value: float) -> None:
        """
        设置参数值

        Args:
            result: 推理结果
            param: 参数名
            value: 参数值
        """
        if not hasattr(result, "uncertainty_info"):
            return

        # 获取模型
        model = result.uncertainty_info.get("model")

        if not model:
            return

        # 根据模型设置参数
        model_info = result.uncertainty_info.get(model)

        if not model_info:
            return

        # 设置参数值
        model_info[param] = value

    def _reapply_uncertainty_model(self, result: InferenceResult) -> None:
        """
        重新应用不确定性模型

        Args:
            result: 推理结果
        """
        if not hasattr(result, "uncertainty_info"):
            return

        # 获取模型
        model_str = result.uncertainty_info.get("model")

        if not model_str:
            return

        try:
            # 转换为模型枚举
            model = UncertaintyModel(model_str)

            # 重新应用模型
            self.base_handler.process_result(result, model)
        except ValueError:
            logger.warning(f"无效的不确定性模型: {model_str}")

    def _generate_sensitivity_description(self, result: SensitivityAnalysisResult) -> str:
        """
        生成敏感性分析描述

        Args:
            result: 敏感性分析结果

        Returns:
            描述
        """
        if result.sensitivity < 0.1:
            impact = "几乎不"
        elif result.sensitivity < 0.3:
            impact = "轻微"
        elif result.sensitivity < 0.6:
            impact = "中等程度"
        elif result.sensitivity < 0.9:
            impact = "明显"
        else:
            impact = "极大程度"

        return f"参数 {result.parameter} 对置信度有{impact}影响，敏感度为 {result.sensitivity:.2f}"

    def generate_visualization_data(self, result: InferenceResult) -> UncertaintyVisualizationData:
        """
        生成可视化数据

        为推理结果的不确定性生成可视化数据。

        Args:
            result: 推理结果

        Returns:
            可视化数据
        """
        if not hasattr(result, "uncertainty_info"):
            # 如果没有不确定性信息，返回基本数据
            return UncertaintyVisualizationData(
                model="unknown",
                confidence=result.confidence,
                uncertainty_range=(
                    max(0.0, result.confidence - 0.1),
                    min(1.0, result.confidence + 0.1),
                ),
            )

        # 获取模型
        model = result.uncertainty_info.get("model", "unknown")

        # 基础数据
        vis_data = UncertaintyVisualizationData(
            model=model,
            confidence=result.confidence,
            uncertainty_range=(0.0, 0.0),  # 将根据模型更新
        )

        # 根据模型类型生成可视化数据
        if model == UncertaintyModel.BAYESIAN.value and "bayesian" in result.uncertainty_info:
            bayesian_info = result.uncertainty_info["bayesian"]
            alpha = bayesian_info.get("posterior_alpha", 1.0)
            beta = bayesian_info.get("posterior_beta", 1.0)

            # 生成Beta分布数据点
            x_values = np.linspace(0, 1, 100)
            from scipy.stats import beta as beta_dist

            y_values = beta_dist.pdf(x_values, alpha, beta)

            # 归一化
            if max(y_values) > 0:
                y_values = y_values / max(y_values)

            # 转换为元组列表
            distribution = [(float(x), float(y)) for x, y in zip(x_values, y_values)]

            # 计算不确定性区间（使用分位数）
            lower = max(0.0, beta.ppf(0.025, alpha, beta))
            upper = min(1.0, beta.ppf(0.975, alpha, beta))

            # 更新可视化数据
            vis_data.uncertainty_range = (lower, upper)
            vis_data.distribution = distribution
            vis_data.distribution_type = "beta"

            # 添加附加指标
            vis_data.additional_metrics = {
                "alpha": alpha,
                "beta": beta,
                "mean": alpha / (alpha + beta),
                "mode": (
                    (alpha - 1) / (alpha + beta - 2)
                    if alpha > 1 and beta > 1
                    else (0 if alpha < 1 else 1)
                ),
                "variance": (alpha * beta) / ((alpha + beta) ** 2 * (alpha + beta + 1)),
            }

        elif (
            model == UncertaintyModel.PROBABILITY.value and "probability" in result.uncertainty_info
        ):
            prob_info = result.uncertainty_info["probability"]

            # 计算不确定性区间
            # 简单起见，使用置信度+/-标准差
            std_dev = 0.1  # 默认标准差

            if "evidence_reliability" in prob_info:
                evidence_rel = prob_info.get("evidence_reliability", [])
                if evidence_rel:
                    # 使用证据可靠性标准差作为不确定性度量
                    std_dev = np.std(evidence_rel) if len(evidence_rel) > 1 else 0.1

            lower = max(0.0, result.confidence - 2 * std_dev)
            upper = min(1.0, result.confidence + 2 * std_dev)

            # 更新可视化数据
            vis_data.uncertainty_range = (lower, upper)
            vis_data.distribution_type = "normal"

            # 生成正态分布数据点
            x_values = np.linspace(
                max(0, result.confidence - 3 * std_dev),
                min(1, result.confidence + 3 * std_dev),
                100,
            )
            from scipy.stats import norm

            y_values = norm.pdf(x_values, result.confidence, std_dev)

            # 归一化
            if max(y_values) > 0:
                y_values = y_values / max(y_values)

            # 转换为元组列表
            distribution = [(float(x), float(y)) for x, y in zip(x_values, y_values)]
            vis_data.distribution = distribution

            # 添加附加指标
            vis_data.additional_metrics = {
                "joint_method": prob_info.get("joint_method", "unknown"),
                "joint_probability": prob_info.get("joint_probability", 0.0),
                "std_dev": std_dev,
            }

        elif model == UncertaintyModel.FUZZY.value and "fuzzy" in result.uncertainty_info:
            fuzzy_info = result.uncertainty_info["fuzzy"]

            # 模糊集合可以用三角形或梯形隶属度函数表示
            # 这里使用三角形隶属度函数
            center = result.confidence
            width = 0.2  # 默认宽度

            # 计算不确定性区间
            lower = max(0.0, center - width / 2)
            upper = min(1.0, center + width / 2)

            # 更新可视化数据
            vis_data.uncertainty_range = (lower, upper)
            vis_data.distribution_type = "triangular"

            # 生成三角形隶属度函数数据点
            x_values = np.linspace(0, 1, 100)
            y_values = np.zeros_like(x_values)

            for i, x in enumerate(x_values):
                if x < lower:
                    y_values[i] = 0
                elif x < center:
                    y_values[i] = (x - lower) / (center - lower)
                elif x < upper:
                    y_values[i] = (upper - x) / (upper - center)
                else:
                    y_values[i] = 0

            # 转换为元组列表
            distribution = [(float(x), float(y)) for x, y in zip(x_values, y_values)]
            vis_data.distribution = distribution

            # 添加附加指标
            vis_data.additional_metrics = {
                "t_norm": fuzzy_info.get("t_norm", "unknown"),
                "fuzzy_result": fuzzy_info.get("fuzzy_result", 0.0),
                "width": width,
            }

        elif model == UncertaintyModel.EVIDENCE.value and "evidence" in result.uncertainty_info:
            ds_info = result.uncertainty_info["evidence"]

            # 证据理论为置信度提供了区间 [belief, plausibility]
            belief = ds_info.get("belief", result.confidence - 0.1)
            plausibility = ds_info.get("plausibility", result.confidence + 0.1)

            # 确保在合法范围内
            belief = max(0.0, belief)
            plausibility = min(1.0, plausibility)

            # 更新可视化数据
            vis_data.uncertainty_range = (belief, plausibility)
            vis_data.distribution_type = "interval"

            # 生成区间数据点
            # 使用简化的表示方法：在区间内均匀分布
            x_values = np.linspace(0, 1, 100)
            y_values = np.zeros_like(x_values)

            for i, x in enumerate(x_values):
                if belief <= x <= plausibility:
                    y_values[i] = 1.0
                else:
                    y_values[i] = 0.0

            # 转换为元组列表
            distribution = [(float(x), float(y)) for x, y in zip(x_values, y_values)]
            vis_data.distribution = distribution

            # 添加附加指标
            vis_data.additional_metrics = {
                "belief": belief,
                "plausibility": plausibility,
                "uncertainty_interval": plausibility - belief,
                "confidence_method": ds_info.get("confidence_method", "unknown"),
            }

        elif model == UncertaintyModel.ENTROPY.value and "entropy" in result.uncertainty_info:
            entropy_info = result.uncertainty_info["entropy"]

            # 熵模型表示不确定性的程度
            combined_entropy = entropy_info.get("combined_entropy", 0.5)

            # 熵越高，不确定性区间越宽
            interval_width = combined_entropy * 0.5
            lower = max(0.0, result.confidence - interval_width)
            upper = min(1.0, result.confidence + interval_width)

            # 更新可视化数据
            vis_data.uncertainty_range = (lower, upper)
            vis_data.distribution_type = "uniform"

            # 生成均匀分布数据点
            x_values = np.linspace(0, 1, 100)
            y_values = np.zeros_like(x_values)

            for i, x in enumerate(x_values):
                if lower <= x <= upper:
                    y_values[i] = 1.0
                else:
                    y_values[i] = 0.0

            # 转换为元组列表
            distribution = [(float(x), float(y)) for x, y in zip(x_values, y_values)]
            vis_data.distribution = distribution

            # 添加附加指标
            vis_data.additional_metrics = {
                "rule_entropy": entropy_info.get("rule_entropy", 0.0),
                "combined_entropy": combined_entropy,
                "entropy_method": entropy_info.get("entropy_method", "unknown"),
            }

        else:
            # 默认使用均匀分布
            lower = max(0.0, result.confidence - 0.1)
            upper = min(1.0, result.confidence + 0.1)

            vis_data.uncertainty_range = (lower, upper)
            vis_data.distribution_type = "uniform"

            # 生成均匀分布数据点
            x_values = np.linspace(0, 1, 100)
            y_values = np.zeros_like(x_values)

            for i, x in enumerate(x_values):
                if lower <= x <= upper:
                    y_values[i] = 1.0
                else:
                    y_values[i] = 0.0

            # 转换为元组列表
            distribution = [(float(x), float(y)) for x, y in zip(x_values, y_values)]
            vis_data.distribution = distribution

        return vis_data

    def explain_composite_uncertainty(self, result: InferenceResult) -> Dict[str, Any]:
        """
        解释复合不确定性

        提供推理结果的复合不确定性解释。

        Args:
            result: 推理结果

        Returns:
            复合不确定性解释
        """
        # 检查是否有复合不确定性信息
        if not hasattr(result, "uncertainty_info") or "composite" not in result.uncertainty_info:
            return {
                "model": "none",
                "confidence": result.confidence,
                "explanation": "没有应用复合不确定性模型",
            }

        # 获取复合不确定性信息
        composite_info = result.uncertainty_info["composite"]
        model_type = composite_info.get("model_type", "unknown")

        # 基础解释
        explanation = {
            "model": composite_info.get("model", "unknown"),
            "model_type": model_type,
            "confidence": result.confidence,
            "details": composite_info,
        }

        # 根据模型类型生成解释
        if model_type == "weighted_average":
            # 加权平均模型
            confidences = composite_info.get("confidences", {})
            weights = composite_info.get("weights", {})

            # 准备解释文本
            models_text = ", ".join(
                [
                    f"{model}({conf:.2f}, 权重:{weights.get(model, 0):.1f})"
                    for model, conf in confidences.items()
                ]
            )

            explanation["explanation"] = (
                f"使用加权平均复合模型，结合了以下模型的结果: {models_text}，"
                f"得到最终置信度 {result.confidence:.4f}"
            )

        elif model_type == "sequential":
            # 序列模型
            sequence_order = composite_info.get("sequence_order", [])
            confidence_sequence = composite_info.get("confidence_sequence", [])

            # 准备解释文本
            steps = []
            for i, model in enumerate(sequence_order):
                if i + 1 < len(confidence_sequence):
                    steps.append(
                        f"{model}({confidence_sequence[i]:.2f} → {confidence_sequence[i + 1]:.2f})"
                    )

            steps_text = " → ".join(steps)

            explanation["explanation"] = (
                f"使用序列复合模型，按顺序应用以下模型: {steps_text}，"
                f"得到最终置信度 {result.confidence:.4f}"
            )

        elif model_type == "bayesian_entropy":
            # 贝叶斯熵模型
            bayesian_confidence = composite_info.get("bayesian_confidence", 0.0)
            entropy_confidence = composite_info.get("entropy_confidence", 0.0)
            bayes_entropy = composite_info.get("bayes_entropy", 0.0)
            model_entropy = composite_info.get("model_entropy", 0.0)
            combined_uncertainty = composite_info.get("combined_uncertainty", 0.0)
            alpha = composite_info.get("alpha", 0.7)
            beta = composite_info.get("beta", 0.3)

            explanation["explanation"] = (
                f"使用贝叶斯熵复合模型，结合贝叶斯置信度({bayesian_confidence:.4f}, 权重:{alpha:.1f})和"
                f"熵置信度({entropy_confidence:.4f}, 权重:{beta:.1f})，"
                f"综合不确定性为{combined_uncertainty:.4f}，"
                f"得到最终置信度 {result.confidence:.4f}"
            )

        elif model_type == "evidence_fuzzy":
            # 证据模糊模型
            belief = composite_info.get("belief", 0.0)
            plausibility = composite_info.get("plausibility", 0.0)
            uncertainty_interval = composite_info.get("uncertainty_interval", 0.0)
            membership = composite_info.get("membership", 0.0)
            probability = composite_info.get("probability", 0.0)
            alpha = composite_info.get("alpha", 0.6)
            beta = composite_info.get("beta", 0.4)

            explanation["explanation"] = (
                f"使用证据模糊复合模型，结合证据理论(belief:{belief:.2f}, plausibility:{plausibility:.2f}, "
                f"uncertainty_interval:{uncertainty_interval:.2f})和"
                f"模糊逻辑(membership:{membership:.2f})，"
                f"计算probability({probability:.4f}, 权重:{alpha:.1f})，"
                f"得到最终置信度 {result.confidence:.4f}"
            )

        elif model_type == "adaptive":
            # 自适应模型
            selected_model = composite_info.get("selected_model", "unknown")
            evidence_count = composite_info.get("evidence_count", 0)
            complexity = composite_info.get("complexity", 0.0)

            explanation["explanation"] = (
                f"使用自适应复合模型，根据证据数量({evidence_count})和复杂度({complexity:.2f})，"
                f"选择了{selected_model}模型，"
                f"得到最终置信度 {result.confidence:.4f}"
            )

        else:
            # 默认解释
            explanation["explanation"] = f"使用未知复合模型，得到置信度 {result.confidence:.4f}"

        return explanation

    def enhance_uncertainty_handler(self) -> None:
        """
        增强不确定性处理器

        向基础不确定性处理器添加增强功能，扩展其能力。
        """
        # 添加方法
        self.base_handler.apply_composite_model = self.apply_composite_model
        self.base_handler.explain_composite_uncertainty = self.explain_composite_uncertainty
        self.base_handler.perform_sensitivity_analysis = self.perform_sensitivity_analysis
        self.base_handler.generate_visualization_data = self.generate_visualization_data

        # 添加属性
        self.base_handler.composite_models = CompositeUncertaintyModel
        self.base_handler.model_weights = self.model_weights
        self.base_handler.sequential_order = self.sequential_order
        self.base_handler.adaptive_thresholds = self.adaptive_thresholds

        logger.info("不确定性处理器增强完成，添加了复合模型、敏感性分析和可视化功能。")


def enhance_uncertainty_handler(
    handler: UncertaintyHandler, config: Dict[str, Any] = None
) -> UncertaintyHandler:
    """
    增强不确定性处理器

    创建增强型不确定性处理器，扩展基础处理器的功能。

    Args:
        handler: 基础不确定性处理器
        config: 配置参数

    Returns:
        增强后的不确定性处理器
    """
    enhancer = EnhancedUncertaintyHandler(handler, config)
    enhancer.enhance_uncertainty_handler()
    return handler
