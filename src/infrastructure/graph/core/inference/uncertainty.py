"""
不确定性处理模块

为知识图谱推理引擎提供不确定性处理功能，支持多种不确定性模型，
包括贝叶斯模型、概率模型、模糊模型、证据模型和熵模型。
"""

import json
import logging
import math
import time
from collections.abc import Callable
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from .models import (
    InferenceResult,  # canonical source, not the inference_engine re-export (breaks cycle, H2)
)


# 配置日志
logger = logging.getLogger(__name__)


class UncertaintyModel(StrEnum):
    """不确定性模型枚举"""

    BAYESIAN = "bayesian"  # 贝叶斯模型
    PROBABILITY = "probability"  # 概率模型
    FUZZY = "fuzzy"  # 模糊模型
    EVIDENCE = "evidence"  # 证据模型
    ENTROPY = "entropy"  # 熵模型


class UncertaintyHandler:
    """
    不确定性处理器

    为推理结果提供不确定性处理和分析功能，支持多种不确定性模型。
    """

    def __init__(self, config: Dict[str, Any] = None) -> None:
        """
        初始化不确定性处理器

        Args:
            config: 配置参数
        """
        self.config = config or {}

        # 获取默认不确定性模型
        self.default_model = UncertaintyModel(
            self.config.get("default_model", UncertaintyModel.BAYESIAN.value)
        )

        # 初始化模型参数
        self.model_params = {
            UncertaintyModel.BAYESIAN: self.config.get("bayesian", {}),
            UncertaintyModel.PROBABILITY: self.config.get("probability", {}),
            UncertaintyModel.FUZZY: self.config.get("fuzzy", {}),
            UncertaintyModel.EVIDENCE: self.config.get("evidence", {}),
            UncertaintyModel.ENTROPY: self.config.get("entropy", {}),
        }

        logger.info(f"不确定性处理器初始化完成，默认模型: {self.default_model.value}")

    def process_result(
        self, result: InferenceResult, model: Optional[UncertaintyModel] = None
    ) -> InferenceResult:
        """
        处理推理结果

        Args:
            result: 推理结果
            model: 不确定性模型

        Returns:
            处理后的推理结果
        """
        # 使用指定模型或默认模型
        uncertainty_model = model or self.default_model

        try:
            # 应用不确定性模型
            if uncertainty_model == UncertaintyModel.BAYESIAN:
                self._apply_bayesian_model(result)
            elif uncertainty_model == UncertaintyModel.PROBABILITY:
                self._apply_probability_model(result)
            elif uncertainty_model == UncertaintyModel.FUZZY:
                self._apply_fuzzy_model(result)
            elif uncertainty_model == UncertaintyModel.EVIDENCE:
                self._apply_evidence_model(result)
            elif uncertainty_model == UncertaintyModel.ENTROPY:
                self._apply_entropy_model(result)
            else:
                logger.warning(f"未知的不确定性模型: {uncertainty_model}")

            # 添加不确定性模型信息
            if not hasattr(result, "uncertainty_info"):
                result.uncertainty_info = {}

            result.uncertainty_info["model"] = uncertainty_model.value

            return result

        except Exception as e:
            logger.error(f"应用不确定性模型 {uncertainty_model.value} 时出错: {e}")
            return result

    def _apply_bayesian_model(self, result: InferenceResult) -> None:
        """
        应用贝叶斯模型

        基于先验概率和证据计算后验概率，通过贝叶斯推理更新置信度。

        Args:
            result: 推理结果
        """
        # 获取模型参数
        params = self.model_params[UncertaintyModel.BAYESIAN]
        prior_alpha = params.get("prior_alpha", 1.0)
        prior_beta = params.get("prior_beta", 1.0)

        # 获取证据计数
        evidence_count = len(result.evidence)

        if evidence_count > 0:
            # 计算证据权重
            evidence_weights = []

            for evidence in result.evidence:
                # 根据证据类型设置权重
                if isinstance(evidence, dict) and "type" in evidence:
                    if evidence["type"] == "relation":
                        # 关系证据权重
                        weight = params.get("relation_weight", 1.0)
                    elif evidence["type"] == "entity":
                        # 实体证据权重
                        weight = params.get("entity_weight", 0.8)
                    else:
                        # 其他类型证据权重
                        weight = params.get("default_weight", 0.5)
                else:
                    # 未知类型证据权重
                    weight = params.get("unknown_weight", 0.3)

                evidence_weights.append(weight)

            # 计算证据总权重
            total_weight = sum(evidence_weights)

            # 贝叶斯更新
            posterior_alpha = prior_alpha + total_weight
            posterior_beta = prior_beta + params.get("evidence_discount", 0.1)

            # 更新置信度
            confidence = posterior_alpha / (posterior_alpha + posterior_beta)

            # 确保置信度在有效范围内
            confidence = max(0.0, min(1.0, confidence))

            # 更新推理结果
            result.confidence = confidence

            # 添加贝叶斯模型信息
            if not hasattr(result, "uncertainty_info"):
                result.uncertainty_info = {}

            result.uncertainty_info["bayesian"] = {
                "prior_alpha": prior_alpha,
                "prior_beta": prior_beta,
                "posterior_alpha": posterior_alpha,
                "posterior_beta": posterior_beta,
                "evidence_count": evidence_count,
                "total_weight": total_weight,
            }

            logger.debug(
                f"贝叶斯模型已应用: 后验 α={posterior_alpha}, β={posterior_beta}, 置信度={confidence}"
            )

    def _apply_probability_model(self, result: InferenceResult) -> None:
        """
        应用概率模型

        基于证据的概率和规则可信度计算联合概率。

        Args:
            result: 推理结果
        """
        # 获取模型参数
        params = self.model_params[UncertaintyModel.PROBABILITY]

        # 获取规则可信度
        rule_reliability = params.get("rule_reliability", 0.9)

        # 获取证据可信度列表
        evidence_reliability = []

        for evidence in result.evidence:
            # 根据证据类型设置可信度
            if isinstance(evidence, dict) and "type" in evidence:
                if evidence["type"] == "relation":
                    # 关系证据可信度
                    reliability = params.get("relation_reliability", 0.9)
                elif evidence["type"] == "entity":
                    # 实体证据可信度
                    reliability = params.get("entity_reliability", 0.8)
                else:
                    # 其他类型证据可信度
                    reliability = params.get("default_reliability", 0.7)
            else:
                # 未知类型证据可信度
                reliability = params.get("unknown_reliability", 0.5)

            evidence_reliability.append(reliability)

        # 计算联合概率（乘法规则）
        if evidence_reliability:
            # 配置联合概率计算方法
            joint_method = params.get("joint_method", "product")

            if joint_method == "product":
                # 乘法规则
                joint_prob = rule_reliability
                for prob in evidence_reliability:
                    joint_prob *= prob
            elif joint_method == "average":
                # 平均规则
                joint_prob = sum([rule_reliability] + evidence_reliability) / (
                    len(evidence_reliability) + 1
                )
            elif joint_method == "noisy_or":
                # Noisy-OR规则
                joint_prob = 1.0 - (1.0 - rule_reliability)
                for prob in evidence_reliability:
                    joint_prob *= 1.0 - prob
                joint_prob = 1.0 - joint_prob
            else:
                # 默认使用乘法规则
                joint_prob = rule_reliability
                for prob in evidence_reliability:
                    joint_prob *= prob

            # 确保概率在有效范围内
            joint_prob = max(0.0, min(1.0, joint_prob))

            # 更新推理结果
            result.confidence = joint_prob

            # 添加概率模型信息
            if not hasattr(result, "uncertainty_info"):
                result.uncertainty_info = {}

            result.uncertainty_info["probability"] = {
                "rule_reliability": rule_reliability,
                "evidence_reliability": evidence_reliability,
                "joint_method": joint_method,
                "joint_probability": joint_prob,
            }

            logger.debug(f"概率模型已应用: 联合概率={joint_prob}, 方法={joint_method}")

    def _apply_fuzzy_model(self, result: InferenceResult) -> None:
        """
        应用模糊模型

        使用模糊逻辑处理不确定性，支持模糊集合和模糊规则。

        Args:
            result: 推理结果
        """
        # 获取模型参数
        params = self.model_params[UncertaintyModel.FUZZY]

        # 获取模糊规则可信度
        rule_membership = params.get("rule_membership", 0.8)

        # 获取证据的隶属度
        evidence_membership = []

        for evidence in result.evidence:
            # 根据证据类型设置隶属度
            if isinstance(evidence, dict) and "type" in evidence:
                if evidence["type"] == "relation":
                    # 关系证据隶属度
                    membership = params.get("relation_membership", 0.9)
                elif evidence["type"] == "entity":
                    # 实体证据隶属度
                    membership = params.get("entity_membership", 0.8)
                else:
                    # 其他类型证据隶属度
                    membership = params.get("default_membership", 0.7)
            else:
                # 未知类型证据隶属度
                membership = params.get("unknown_membership", 0.5)

            evidence_membership.append(membership)

        # 计算模糊逻辑结果
        if evidence_membership:
            # 配置模糊操作
            t_norm = params.get("t_norm", "min")

            if t_norm == "min":
                # 最小T-范数
                fuzzy_result = min([rule_membership] + evidence_membership)
            elif t_norm == "product":
                # 代数积T-范数
                fuzzy_result = rule_membership
                for membership in evidence_membership:
                    fuzzy_result *= membership
            elif t_norm == "lukasiewicz":
                # Łukasiewicz T-范数
                fuzzy_result = max(
                    0, rule_membership + sum(evidence_membership) - len(evidence_membership)
                )
            else:
                # 默认使用最小T-范数
                fuzzy_result = min([rule_membership] + evidence_membership)

            # 确保结果在有效范围内
            fuzzy_result = max(0.0, min(1.0, fuzzy_result))

            # 更新推理结果
            result.confidence = fuzzy_result

            # 添加模糊模型信息
            if not hasattr(result, "uncertainty_info"):
                result.uncertainty_info = {}

            result.uncertainty_info["fuzzy"] = {
                "rule_membership": rule_membership,
                "evidence_membership": evidence_membership,
                "t_norm": t_norm,
                "fuzzy_result": fuzzy_result,
            }

            logger.debug(f"模糊模型已应用: 模糊结果={fuzzy_result}, T-范数={t_norm}")

    def _apply_evidence_model(self, result: InferenceResult) -> None:
        """
        应用证据模型

        使用Dempster-Shafer证据理论处理不确定性。

        Args:
            result: 推理结果
        """
        # 获取模型参数
        params = self.model_params[UncertaintyModel.EVIDENCE]

        # 获取规则置信度
        rule_belief = params.get("rule_belief", 0.8)
        rule_plausibility = params.get("rule_plausibility", 0.9)

        # 获取证据的信度和似然度
        evidence_beliefs = []
        evidence_plausibilities = []

        for evidence in result.evidence:
            # 根据证据类型设置信度和似然度
            if isinstance(evidence, dict) and "type" in evidence:
                if evidence["type"] == "relation":
                    # 关系证据
                    belief = params.get("relation_belief", 0.8)
                    plausibility = params.get("relation_plausibility", 0.9)
                elif evidence["type"] == "entity":
                    # 实体证据
                    belief = params.get("entity_belief", 0.7)
                    plausibility = params.get("entity_plausibility", 0.8)
                else:
                    # 其他类型证据
                    belief = params.get("default_belief", 0.6)
                    plausibility = params.get("default_plausibility", 0.7)
            else:
                # 未知类型证据
                belief = params.get("unknown_belief", 0.5)
                plausibility = params.get("unknown_plausibility", 0.6)

            evidence_beliefs.append(belief)
            evidence_plausibilities.append(plausibility)

        # 应用Dempster-Shafer组合规则
        if evidence_beliefs:
            # 初始信度和似然度
            combined_belief = rule_belief
            combined_plausibility = rule_plausibility

            # 逐一组合证据
            for i in range(len(evidence_beliefs)):
                belief = evidence_beliefs[i]
                plausibility = evidence_plausibilities[i]

                # Dempster组合规则
                # 计算冲突度 K
                k = combined_belief * (1 - plausibility) + (1 - combined_belief) * belief

                # 如果没有完全冲突，进行组合
                if k < 1:
                    # 更新信度
                    combined_belief = (
                        combined_belief * belief
                        + combined_belief * (1 - belief)
                        + (1 - combined_belief) * belief
                    ) / (1 - k)

                    # 更新似然度
                    combined_plausibility = 1 - (1 - combined_plausibility) * (1 - plausibility) / (
                        1 - k
                    )

            # 确保结果在有效范围内
            combined_belief = max(0.0, min(1.0, combined_belief))
            combined_plausibility = max(combined_belief, min(1.0, combined_plausibility))

            # 计算不确定性间隔
            uncertainty_interval = combined_plausibility - combined_belief

            # 计算最终置信度
            # 配置置信度计算方法
            confidence_method = params.get("confidence_method", "belief")

            if confidence_method == "belief":
                # 使用信度作为置信度
                confidence = combined_belief
            elif confidence_method == "plausibility":
                # 使用似然度作为置信度
                confidence = combined_plausibility
            elif confidence_method == "average":
                # 使用信度和似然度的平均值作为置信度
                confidence = (combined_belief + combined_plausibility) / 2
            elif confidence_method == "pignistic":
                # 使用概率转换作为置信度
                confidence = combined_belief + uncertainty_interval / 2
            else:
                # 默认使用信度作为置信度
                confidence = combined_belief

            # 更新推理结果
            result.confidence = confidence

            # 添加证据模型信息
            if not hasattr(result, "uncertainty_info"):
                result.uncertainty_info = {}

            result.uncertainty_info["evidence"] = {
                "belief": combined_belief,
                "plausibility": combined_plausibility,
                "uncertainty_interval": uncertainty_interval,
                "confidence_method": confidence_method,
            }

            logger.debug(
                f"证据模型已应用: 信度={combined_belief}, 似然度={combined_plausibility}, 置信度={confidence}"
            )

    def _apply_entropy_model(self, result: InferenceResult) -> None:
        """
        应用熵模型

        使用信息熵度量不确定性，熵越高表示不确定性越大。

        Args:
            result: 推理结果
        """
        # 获取模型参数
        params = self.model_params[UncertaintyModel.ENTROPY]

        # 获取规则置信度
        rule_confidence = result.confidence

        # 计算熵
        # 避免计算 log(0)
        p = max(1e-10, min(1 - 1e-10, rule_confidence))
        entropy = -p * math.log2(p) - (1 - p) * math.log2(1 - p)

        # 将熵归一化到 [0, 1] 区间
        # 二元分布的最大熵是 1，当 p = 0.5 时
        normalized_entropy = entropy / 1.0

        # 计算证据熵
        evidence_entropies = []

        for evidence in result.evidence:
            # 获取证据置信度
            if isinstance(evidence, dict) and "confidence" in evidence:
                evidence_confidence = evidence["confidence"]
            else:
                # 默认证据置信度
                evidence_confidence = params.get("default_evidence_confidence", 0.8)

            # 计算证据熵
            p_evidence = max(1e-10, min(1 - 1e-10, evidence_confidence))
            evidence_entropy = -p_evidence * math.log2(p_evidence) - (1 - p_evidence) * math.log2(
                1 - p_evidence
            )
            evidence_entropies.append(evidence_entropy / 1.0)  # 归一化

        # 计算综合熵
        if evidence_entropies:
            # 配置熵组合方法
            entropy_method = params.get("entropy_method", "weighted")

            if entropy_method == "weighted":
                # 加权平均
                rule_weight = params.get("rule_weight", 0.6)
                evidence_weight = params.get("evidence_weight", 0.4)

                combined_entropy = rule_weight * normalized_entropy + evidence_weight * sum(
                    evidence_entropies
                ) / len(evidence_entropies)
            elif entropy_method == "max":
                # 最大熵
                combined_entropy = max(normalized_entropy, max(evidence_entropies))
            elif entropy_method == "min":
                # 最小熵
                combined_entropy = min(normalized_entropy, min(evidence_entropies))
            else:
                # 默认使用加权平均
                rule_weight = params.get("rule_weight", 0.6)
                evidence_weight = params.get("evidence_weight", 0.4)

                combined_entropy = rule_weight * normalized_entropy + evidence_weight * sum(
                    evidence_entropies
                ) / len(evidence_entropies)

            # 确保熵在有效范围内
            combined_entropy = max(0.0, min(1.0, combined_entropy))

            # 从熵计算置信度
            # 熵越高，置信度越低
            confidence = 1.0 - combined_entropy

            # 调整置信度
            if params.get("use_scaling", True):
                # 缩放参数
                alpha = params.get("alpha", 2.0)
                beta = params.get("beta", 0.5)

                # 应用缩放
                confidence = beta + (1.0 - beta) * (1.0 - math.pow(combined_entropy, alpha))

            # 更新推理结果
            result.confidence = confidence

            # 添加熵模型信息
            if not hasattr(result, "uncertainty_info"):
                result.uncertainty_info = {}

            result.uncertainty_info["entropy"] = {
                "rule_entropy": normalized_entropy,
                "evidence_entropies": evidence_entropies,
                "combined_entropy": combined_entropy,
                "entropy_method": entropy_method,
            }

            logger.debug(f"熵模型已应用: 熵值={combined_entropy}, 置信度={confidence}")

    def explain_uncertainty(self, result: InferenceResult) -> Dict[str, Any]:
        """
        解释不确定性

        提供推理结果的不确定性解释。

        Args:
            result: 推理结果

        Returns:
            不确定性解释
        """
        # 检查是否有不确定性信息
        if not hasattr(result, "uncertainty_info") or not result.uncertainty_info:
            return {
                "model": self.default_model.value,
                "confidence": result.confidence,
                "explanation": "没有应用不确定性模型或没有不确定性信息",
            }

        # 获取不确定性模型
        model = result.uncertainty_info.get("model", self.default_model.value)

        # 基础解释
        explanation = {
            "model": model,
            "confidence": result.confidence,
        }

        # 根据模型添加详细解释
        if model == UncertaintyModel.BAYESIAN.value and "bayesian" in result.uncertainty_info:
            bayesian_info = result.uncertainty_info["bayesian"]

            explanation["details"] = {
                "model_type": "贝叶斯模型",
                "prior_alpha": bayesian_info.get("prior_alpha"),
                "prior_beta": bayesian_info.get("prior_beta"),
                "posterior_alpha": bayesian_info.get("posterior_alpha"),
                "posterior_beta": bayesian_info.get("posterior_beta"),
                "evidence_count": bayesian_info.get("evidence_count"),
                "total_weight": bayesian_info.get("total_weight"),
            }

            explanation["explanation"] = (
                f"使用贝叶斯模型，基于 {bayesian_info.get('evidence_count')} 条证据（总权重 {bayesian_info.get('total_weight'):.2f}）"
                f"将先验分布 Beta({bayesian_info.get('prior_alpha'):.2f}, {bayesian_info.get('prior_beta'):.2f}) "
                f"更新为后验分布 Beta({bayesian_info.get('posterior_alpha'):.2f}, {bayesian_info.get('posterior_beta'):.2f})，"
                f"得到置信度 {result.confidence:.4f}"
            )

        elif (
            model == UncertaintyModel.PROBABILITY.value and "probability" in result.uncertainty_info
        ):
            prob_info = result.uncertainty_info["probability"]

            explanation["details"] = {
                "model_type": "概率模型",
                "rule_reliability": prob_info.get("rule_reliability"),
                "evidence_reliability": prob_info.get("evidence_reliability"),
                "joint_method": prob_info.get("joint_method"),
                "joint_probability": prob_info.get("joint_probability"),
            }

            method_name = {"product": "乘积", "average": "平均", "noisy_or": "Noisy-OR"}.get(
                prob_info.get("joint_method"), prob_info.get("joint_method")
            )

            explanation["explanation"] = (
                f"使用概率模型，采用 {method_name} 方法计算联合概率，"
                f"规则可信度为 {prob_info.get('rule_reliability'):.4f}，"
                f"证据可信度为 {', '.join([f'{r:.2f}' for r in prob_info.get('evidence_reliability', [])])}，"
                f"得到置信度 {result.confidence:.4f}"
            )

        elif model == UncertaintyModel.FUZZY.value and "fuzzy" in result.uncertainty_info:
            fuzzy_info = result.uncertainty_info["fuzzy"]

            explanation["details"] = {
                "model_type": "模糊模型",
                "rule_membership": fuzzy_info.get("rule_membership"),
                "evidence_membership": fuzzy_info.get("evidence_membership"),
                "t_norm": fuzzy_info.get("t_norm"),
                "fuzzy_result": fuzzy_info.get("fuzzy_result"),
            }

            t_norm_name = {"min": "最小", "product": "代数积", "lukasiewicz": "Łukasiewicz"}.get(
                fuzzy_info.get("t_norm"), fuzzy_info.get("t_norm")
            )

            explanation["explanation"] = (
                f"使用模糊模型，采用 {t_norm_name} T-范数，"
                f"规则隶属度为 {fuzzy_info.get('rule_membership'):.4f}，"
                f"证据隶属度为 {', '.join([f'{m:.2f}' for m in fuzzy_info.get('evidence_membership', [])])}，"
                f"得到置信度 {result.confidence:.4f}"
            )

        elif model == UncertaintyModel.EVIDENCE.value and "evidence" in result.uncertainty_info:
            ds_info = result.uncertainty_info["evidence"]

            explanation["details"] = {
                "model_type": "证据模型",
                "belief": ds_info.get("belief"),
                "plausibility": ds_info.get("plausibility"),
                "uncertainty_interval": ds_info.get("uncertainty_interval"),
                "confidence_method": ds_info.get("confidence_method"),
            }

            method_name = {
                "belief": "信度",
                "plausibility": "似然度",
                "average": "信度和似然度的平均值",
                "pignistic": "概率转换",
            }.get(ds_info.get("confidence_method"), ds_info.get("confidence_method"))

            explanation["explanation"] = (
                f"使用证据模型（Dempster-Shafer理论），"
                f"组合信度为 {ds_info.get('belief'):.4f}，"
                f"组合似然度为 {ds_info.get('plausibility'):.4f}，"
                f"不确定性间隔为 {ds_info.get('uncertainty_interval'):.4f}，"
                f"采用 {method_name} 作为置信度，"
                f"得到置信度 {result.confidence:.4f}"
            )

        elif model == UncertaintyModel.ENTROPY.value and "entropy" in result.uncertainty_info:
            entropy_info = result.uncertainty_info["entropy"]

            explanation["details"] = {
                "model_type": "熵模型",
                "rule_entropy": entropy_info.get("rule_entropy"),
                "evidence_entropies": entropy_info.get("evidence_entropies"),
                "combined_entropy": entropy_info.get("combined_entropy"),
                "entropy_method": entropy_info.get("entropy_method"),
            }

            method_name = {"weighted": "加权平均", "max": "最大熵", "min": "最小熵"}.get(
                entropy_info.get("entropy_method"), entropy_info.get("entropy_method")
            )

            explanation["explanation"] = (
                f"使用熵模型，采用 {method_name} 方法计算组合熵，"
                f"规则熵为 {entropy_info.get('rule_entropy'):.4f}，"
                f"证据熵为 {', '.join([f'{e:.2f}' for e in entropy_info.get('evidence_entropies', [])])}，"
                f"组合熵为 {entropy_info.get('combined_entropy'):.4f}，"
                f"得到置信度 {result.confidence:.4f}"
            )

        else:
            # 默认解释
            explanation["explanation"] = (
                f"置信度为 {result.confidence:.4f}，但没有详细的不确定性信息可用"
            )

        return explanation


# 使用示例
if __name__ == "__main__":
    # 配置日志
    logging.basicConfig(level=logging.INFO)

    # 创建不确定性处理器
    config = {
        "default_model": "bayesian",
        "bayesian": {
            "prior_alpha": 1.0,
            "prior_beta": 1.0,
            "relation_weight": 1.0,
            "entity_weight": 0.8,
            "default_weight": 0.5,
            "unknown_weight": 0.3,
            "evidence_discount": 0.1,
        },
        "probability": {
            "rule_reliability": 0.9,
            "relation_reliability": 0.9,
            "entity_reliability": 0.8,
            "default_reliability": 0.7,
            "unknown_reliability": 0.5,
            "joint_method": "product",
        },
        "fuzzy": {
            "rule_membership": 0.8,
            "relation_membership": 0.9,
            "entity_membership": 0.8,
            "default_membership": 0.7,
            "unknown_membership": 0.5,
            "t_norm": "min",
        },
        "evidence": {
            "rule_belief": 0.8,
            "rule_plausibility": 0.9,
            "relation_belief": 0.8,
            "relation_plausibility": 0.9,
            "entity_belief": 0.7,
            "entity_plausibility": 0.8,
            "default_belief": 0.6,
            "default_plausibility": 0.7,
            "unknown_belief": 0.5,
            "unknown_plausibility": 0.6,
            "confidence_method": "belief",
        },
        "entropy": {
            "rule_weight": 0.6,
            "evidence_weight": 0.4,
            "default_evidence_confidence": 0.8,
            "entropy_method": "weighted",
            "use_scaling": True,
            "alpha": 2.0,
            "beta": 0.5,
        },
    }

    handler = UncertaintyHandler(config)

    # 创建推理结果
    result = InferenceResult(
        conclusion={"source_id": "A", "target_id": "C", "relationship_type": "contains"},
        confidence=0.8,
        evidence=[
            {
                "id": "R1",
                "type": "relation",
                "source_id": "A",
                "target_id": "B",
                "relationship_type": "contains",
            },
            {
                "id": "R2",
                "type": "relation",
                "source_id": "B",
                "target_id": "C",
                "relationship_type": "contains",
            },
        ],
        explanation="根据传递规则，如果A包含B，且B包含C，则A包含C",
        inference_type="transitive_relation",
    )

    # 处理推理结果
    processed_result = handler.process_result(result)

    # 打印处理后的推理结果
    print(f"原始置信度: {result.confidence}")
    print(f"处理后置信度: {processed_result.confidence}")

    # 获取并打印不确定性解释
    explanation = handler.explain_uncertainty(processed_result)
    print(f"不确定性解释: {explanation['explanation']}")

    # 测试不同的不确定性模型
    for model_name in ["bayesian", "probability", "fuzzy", "evidence", "entropy"]:
        model = UncertaintyModel(model_name)

        # 复制推理结果
        test_result = InferenceResult(
            conclusion=result.conclusion,
            confidence=result.confidence,
            evidence=result.evidence,
            explanation=result.explanation,
            inference_type=result.inference_type,
        )

        # 应用模型
        processed = handler.process_result(test_result, model)

        # 获取解释
        expl = handler.explain_uncertainty(processed)

        print(f"\n模型: {model_name}")
        print(f"置信度: {processed.confidence}")
        print(f"解释: {expl['explanation']}")
