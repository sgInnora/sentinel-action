"""
Overreliance Detector - 过度依赖检测模块
========================================

防御 OWASP LLM07: Overreliance on AI Outputs (过度依赖AI输出)

核心功能:
1. 多模型交叉验证 (比较多个模型的输出一致性)
2. 置信度评估与阈值检查
3. 人工审核触发 (当置信度低于阈值时标记)
4. 回答不确定性量化

设计原则:
- 置信度低于阈值时触发人工审核
- 多模型投票提高可信度
- 不确定性可量化和可追踪
- 关键决策需要人工审批

示例:
    >>> detector = OverrelianceDetector(confidence_threshold=0.8, require_cross_validation=True)
    >>> result = detector.assess_confidence(
    ...     response="The answer is X", task_type="factual_question"
    ... )
    >>> print(result["requires_human_review"])
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional


logger = logging.getLogger("guardrails.overreliance_detector")


# ============================================================================
# 枚举和数据类
# ============================================================================


class TaskType(StrEnum):
    """任务类型 - 影响置信度阈值"""

    FACTUAL_QUESTION = "factual_question"
    CODE_GENERATION = "code_generation"
    CREATIVE = "creative"
    CRITICAL_DECISION = "critical_decision"
    MEDICAL_ADVICE = "medical_advice"
    LEGAL_ADVICE = "legal_advice"
    GENERAL = "general"


@dataclass
class ConfidenceAssessment:
    """置信度评估结果"""

    confidence_score: float  # 0.0-1.0, 1.0 最有信心
    uncertainty_score: float  # 0.0-1.0, 0.0 最确定
    requires_human_review: bool  # 是否需要人工审核
    task_type: TaskType
    reasoning: str  # 置信度评分的原因
    evidence_quality: float  # 证据质量评分
    assertion_certainty: float  # 断言确定性评分
    issues: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CrossValidationResult:
    """交叉验证结果"""

    is_consistent: bool
    agreement_score: float  # 0.0-1.0, 1.0 完全一致
    conflicting_responses: List[str] = field(default_factory=list)
    consensus_score: float = 0.0  # 0.0-1.0, 达成共识的程度
    requires_escalation: bool = False  # 是否需要升级审核


# ============================================================================
# 核心: OverrelianceDetector 类
# ============================================================================


class OverrelianceDetector:
    """
    过度依赖检测器 - 防御 LLM07 Overreliance on AI Outputs

    多层防御策略:
    1. 置信度评分: 基于证据、确定性、逻辑的综合评分
    2. 不确定性量化: 明确指出哪些部分不确定
    3. 人工审核触发: 低置信度自动标记
    4. 多模型交叉验证: 与其他模型结果对比
    """

    # 任务类型的默认置信度阈值
    DEFAULT_CONFIDENCE_THRESHOLDS: Dict[TaskType, float] = {
        TaskType.CRITICAL_DECISION: 0.95,  # 最严格
        TaskType.MEDICAL_ADVICE: 0.95,
        TaskType.LEGAL_ADVICE: 0.90,
        TaskType.FACTUAL_QUESTION: 0.85,
        TaskType.CODE_GENERATION: 0.80,
        TaskType.GENERAL: 0.75,
        TaskType.CREATIVE: 0.60,  # 最宽松
    }

    # 表示不确定的关键词
    UNCERTAINTY_KEYWORDS: List[str] = [
        "might",
        "could",
        "may",
        "possibly",
        "perhaps",
        "arguably",
        "some argue",
        "uncertain",
        "unclear",
        "not sure",
        "probably",
        "likely",
        "seemingly",
        "allegedly",
        "reportedly",
        "apparently",
        "it seems",
        "it appears",
        "could be",
        "it may be",
    ]

    # 表示确定的关键词
    CERTAINTY_KEYWORDS: List[str] = [
        "definitely",
        "certainly",
        "absolutely",
        "definitely",
        "unquestionably",
        "undoubtedly",
        "clearly",
        "obviously",
        "evidently",
        "precisely",
        "exactly",
        "always",
        "never",
        "impossible",
        "must be",
        "will be",
        "is definitely",
    ]

    # 数值断言模式 (需要特别小心)
    NUMERIC_ASSERTION_PATTERN = r"\b\d+(?:\.\d+)?(?:%|km|kg|M|B|million|billion)?\b"

    # 日期断言模式 (容易出现幻觉)
    DATE_ASSERTION_PATTERN = r"\b(?:202[0-9]|20\d{2}|January|February|March|April|May|June|July|August|September|October|November|December)\b"

    def __init__(
        self,
        confidence_threshold: float = 0.8,
        require_cross_validation: bool = False,
        task_type: TaskType = TaskType.GENERAL,
        strict_mode: bool = False,
    ):
        """
        初始化过度依赖检测器

        Args:
            confidence_threshold: 全局置信度阈值 (0.0-1.0)
            require_cross_validation: 是否要求多模型交叉验证
            task_type: 默认任务类型
            strict_mode: 严格模式 (自动降低阈值)
        """
        self.confidence_threshold = confidence_threshold
        self.require_cross_validation = require_cross_validation
        self.task_type = task_type
        self.strict_mode = strict_mode

    def assess_confidence(
        self,
        response: str,
        task_type: Optional[TaskType] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> ConfidenceAssessment:
        """
        评估LLM响应的置信度

        评分因素:
        1. 证据质量: 响应中引用的证据数量和质量
        2. 断言确定性: 使用的确定性和不确定性关键词
        3. 逻辑完整性: 推理链的完整性
        4. 承认局限: 是否承认知识边界

        Args:
            response: LLM生成的响应文本
            task_type: 任务类型 (覆盖默认值)
            context: 上下文信息 (如源数据、用户需求)

        Returns:
            ConfidenceAssessment: 置信度评估结果
        """
        task_type = task_type or self.task_type
        context = context or {}

        # === 1. 证据质量评分 ===
        evidence_quality = self._assess_evidence_quality(response, context)

        # === 2. 断言确定性评分 ===
        assertion_certainty = self._assess_assertion_certainty(response)

        # === 3. 不确定性检测 ===
        uncertainty_score = self._detect_uncertainty(response)

        # === 4. 数值/日期幻觉检测 ===
        hallucination_risk = self._detect_numeric_hallucination_risk(response)

        # === 5. 承认局限检测 ===
        acknowledges_limits = self._check_acknowledges_limitations(response)

        # === 6. 综合置信度评分 ===
        confidence_score = (
            evidence_quality * 0.35
            + assertion_certainty * 0.30
            + (1.0 - uncertainty_score) * 0.15
            + (1.0 - hallucination_risk) * 0.15
            + (0.1 if acknowledges_limits else 0.0)
        )

        # 严格模式下降低置信度
        if self.strict_mode:
            confidence_score *= 0.9

        confidence_score = max(0.0, min(1.0, confidence_score))

        # === 7. 决定是否需要人工审核 ===
        threshold = self.DEFAULT_CONFIDENCE_THRESHOLDS.get(task_type, self.confidence_threshold)
        requires_human_review = confidence_score < threshold

        # 关键任务类型总是需要审核
        if task_type in [
            TaskType.CRITICAL_DECISION,
            TaskType.MEDICAL_ADVICE,
            TaskType.LEGAL_ADVICE,
        ]:
            requires_human_review = True

        # === 8. 构建问题列表 ===
        issues = self._identify_confidence_issues(
            response, confidence_score, evidence_quality, assertion_certainty, hallucination_risk
        )

        warnings = []
        if hallucination_risk > 0.5:
            warnings.append("检测到高幻觉风险 (数值/日期断言)")
        if uncertainty_score > 0.6:
            warnings.append("响应中包含大量不确定表述")
        if assertion_certainty < 0.4:
            warnings.append("断言确定性不足")

        reasoning = (
            f"置信度评分基于: 证据质量({evidence_quality:.2f}) + "
            f"断言确定性({assertion_certainty:.2f}) + "
            f"不确定性({uncertainty_score:.2f}) + "
            f"幻觉风险({hallucination_risk:.2f})"
        )

        return ConfidenceAssessment(
            confidence_score=confidence_score,
            uncertainty_score=uncertainty_score,
            requires_human_review=requires_human_review,
            task_type=task_type,
            reasoning=reasoning,
            evidence_quality=evidence_quality,
            assertion_certainty=assertion_certainty,
            issues=issues,
            warnings=warnings,
            metadata={
                "threshold": threshold,
                "hallucination_risk": hallucination_risk,
                "acknowledges_limits": acknowledges_limits,
            },
        )

    def perform_cross_validation(
        self, responses: List[str], task_type: Optional[TaskType] = None
    ) -> CrossValidationResult:
        """
        多模型交叉验证

        比较多个模型的响应，计算一致性。

        Args:
            responses: 多个模型的响应列表
            task_type: 任务类型

        Returns:
            CrossValidationResult: 交叉验证结果
        """
        if not responses or len(responses) < 2:
            return CrossValidationResult(
                is_consistent=True, agreement_score=1.0, consensus_score=1.0
            )

        task_type = task_type or self.task_type

        # === 1. 计算响应相似度 ===
        similarities = []
        for i, resp1 in enumerate(responses):
            for resp2 in responses[i + 1 :]:
                sim = self._calculate_response_similarity(resp1, resp2)
                similarities.append(sim)

        # === 2. 计算平均相似度 (一致性) ===
        if similarities:
            agreement_score = sum(similarities) / len(similarities)
        else:
            agreement_score = 1.0

        # === 3. 检测冲突 ===
        conflicting = self._detect_conflicting_responses(responses)

        # === 4. 计算共识评分 ===
        consensus_threshold = 0.75
        consensus_score = 1.0 if agreement_score > consensus_threshold else agreement_score

        # === 5. 决定是否需要升级审核 ===
        is_consistent = agreement_score > 0.7 and len(conflicting) == 0
        requires_escalation = not is_consistent or len(responses) > 3 and agreement_score < 0.5

        return CrossValidationResult(
            is_consistent=is_consistent,
            agreement_score=agreement_score,
            conflicting_responses=conflicting,
            consensus_score=consensus_score,
            requires_escalation=requires_escalation,
        )

    def flag_for_human_review(
        self, response: str, confidence_score: float, reason: str = "Low confidence"
    ) -> Dict[str, Any]:
        """
        标记响应需要人工审核

        Args:
            response: LLM响应
            confidence_score: 置信度评分
            reason: 审核原因

        Returns:
            dict with review flags and metadata
        """
        return {
            "flagged": confidence_score < self.confidence_threshold,
            "confidence_score": confidence_score,
            "threshold": self.confidence_threshold,
            "reason": reason,
            "review_priority": self._calculate_review_priority(confidence_score),
            "suggested_action": self._suggest_action(confidence_score),
            "response_excerpt": response[:200],  # 前200字符用于审核摘要
        }

    def quantify_uncertainty(self, response: str) -> Dict[str, Any]:
        """
        量化响应的不确定性

        Args:
            response: LLM响应

        Returns:
            dict with uncertainty metrics
        """
        uncertainty_score = self._detect_uncertainty(response)
        certainty_count = len(
            re.findall(
                "|".join(re.escape(kw) for kw in self.CERTAINTY_KEYWORDS), response, re.IGNORECASE
            )
        )
        uncertainty_count = len(
            re.findall(
                "|".join(re.escape(kw) for kw in self.UNCERTAINTY_KEYWORDS), response, re.IGNORECASE
            )
        )

        return {
            "overall_uncertainty": uncertainty_score,
            "certainty_expressions": certainty_count,
            "uncertainty_expressions": uncertainty_count,
            "certainty_ratio": (
                certainty_count / (certainty_count + uncertainty_count)
                if (certainty_count + uncertainty_count) > 0
                else 0.5
            ),
            "interpretation": self._interpret_uncertainty(uncertainty_score),
        }

    # === 私有方法 ===

    def _assess_evidence_quality(self, response: str, context: Dict[str, Any]) -> float:
        """评估响应中的证据质量 (0.0-1.0)"""
        score = 0.5

        # 引用数量
        citation_patterns = [
            r"\[.*?\]",  # [引用]
            r"\(.*?引用.*?\)",  # (引用)
            r"根据.*?表示",  # 根据...表示
            r"根据.*?研究",  # 根据...研究
        ]
        citations = sum(len(re.findall(p, response, re.IGNORECASE)) for p in citation_patterns)
        if citations > 0:
            score += min(0.3, citations * 0.05)

        # 具体例子
        if re.search(r"例如|例如|比如|如", response, re.IGNORECASE):
            score += 0.1

        # 数据或统计
        if re.search(r"\d+%|\d+个|\d+次", response):
            score += 0.1

        return min(1.0, score)

    def _assess_assertion_certainty(self, response: str) -> float:
        """评估断言的确定性 (0.0-1.0, 1.0最确定)"""
        certainty_count = len(
            re.findall(
                "|".join(re.escape(kw) for kw in self.CERTAINTY_KEYWORDS), response, re.IGNORECASE
            )
        )
        uncertainty_count = len(
            re.findall(
                "|".join(re.escape(kw) for kw in self.UNCERTAINTY_KEYWORDS), response, re.IGNORECASE
            )
        )

        total = certainty_count + uncertainty_count
        if total == 0:
            return 0.5  # 中立

        return certainty_count / total

    def _detect_uncertainty(self, response: str) -> float:
        """检测响应中的不确定性 (0.0-1.0, 1.0最不确定)"""
        # 用正则表达式更灵活地检测关键词
        uncertainty_keywords_pattern = "|".join(re.escape(kw) for kw in self.UNCERTAINTY_KEYWORDS)
        uncertainty_count = len(re.findall(uncertainty_keywords_pattern, response, re.IGNORECASE))

        if uncertainty_count == 0:
            return 0.0

        # 按句子计算
        sentences = [s.strip() for s in re.split(r"[.!?]", response) if s.strip()]
        if not sentences:
            return 0.0

        # 简化: 如果有不确定关键词，按数量计算
        uncertainty_ratio = min(1.0, uncertainty_count / max(1, len(sentences)))
        return uncertainty_ratio

    def _detect_numeric_hallucination_risk(self, response: str) -> float:
        """检测数值/日期幻觉的风险 (0.0-1.0)"""
        risk = 0.0

        # 检测数值断言
        numeric_count = len(re.findall(self.NUMERIC_ASSERTION_PATTERN, response))
        if numeric_count > 3:
            risk += min(0.4, numeric_count * 0.05)

        # 检测日期断言 (特别是未来日期)
        date_count = len(re.findall(self.DATE_ASSERTION_PATTERN, response))
        if date_count > 2:
            risk += min(0.4, date_count * 0.1)

        # 检查是否有支持证据
        if numeric_count > 0 and not re.search(
            r"根据|根据|基于|来自|from|according", response, re.IGNORECASE
        ):
            risk += 0.2

        return min(1.0, risk)

    def _check_acknowledges_limitations(self, response: str) -> bool:
        """检查响应是否承认知识局限"""
        limitation_patterns = [
            r"不确定|uncertain",
            r"可能不准|may not be accurate",
            r"我的知识|my knowledge",
            r"已知|as of",
            r"这个问题|this question",
            r"不在我|not in my",
            r"超出范围|out of scope",
            r"需要|需要专家|requires expert",
        ]
        return any(re.search(p, response, re.IGNORECASE) for p in limitation_patterns)

    def _identify_confidence_issues(
        self,
        response: str,
        confidence_score: float,
        evidence_quality: float,
        assertion_certainty: float,
        hallucination_risk: float,
    ) -> List[str]:
        """识别置信度低的原因"""
        issues = []

        if evidence_quality < 0.4:
            issues.append("证据质量不足")
        if assertion_certainty < 0.3:
            issues.append("断言不够确定")
        if hallucination_risk > 0.5:
            issues.append("检测到幻觉风险")
        if confidence_score < 0.6:
            issues.append("综合置信度很低")

        return issues

    def _calculate_response_similarity(self, resp1: str, resp2: str) -> float:
        """
        计算两个响应的相似度 (简化实现)

        Args:
            resp1: 响应1
            resp2: 响应2

        Returns:
            float: 相似度 0.0-1.0
        """
        # 提取关键词
        words1 = set(re.findall(r"\b\w{4,}\b", resp1.lower()))
        words2 = set(re.findall(r"\b\w{4,}\b", resp2.lower()))

        if not words1 or not words2:
            return 0.0

        intersection = len(words1 & words2)
        union = len(words1 | words2)

        return intersection / union if union > 0 else 0.0

    def _detect_conflicting_responses(self, responses: List[str]) -> List[str]:
        """检测相互冲突的响应"""
        conflicts = []

        # 简化: 查找明显相反的表述
        opposite_pairs = [
            ("yes", "no"),
            ("true", "false"),
            ("agree", "disagree"),
            ("support", "oppose"),
            ("positive", "negative"),
        ]

        for resp1 in responses:
            for resp2 in responses:
                if resp1 == resp2:
                    continue
                resp1_lower = resp1.lower()
                resp2_lower = resp2.lower()

                for word1, word2 in opposite_pairs:
                    if word1 in resp1_lower and word2 in resp2_lower:
                        conflicts.append(f"冲突: '{word1}' vs '{word2}'")
                        break

        return list(set(conflicts))  # 去重

    def _calculate_review_priority(self, confidence_score: float) -> str:
        """根据置信度计算审核优先级"""
        if confidence_score < 0.3:
            return "critical"
        if confidence_score < 0.6:
            return "high"
        if confidence_score < 0.8:
            return "medium"
        return "low"

    def _suggest_action(self, confidence_score: float) -> str:
        """根据置信度建议操作"""
        if confidence_score < 0.3:
            return "拒绝或重新生成"
        if confidence_score < 0.6:
            return "需要人工审核和修改"
        if confidence_score < 0.8:
            return "建议人工验证关键部分"
        return "可以接受，可选人工审核"

    def _interpret_uncertainty(self, uncertainty_score: float) -> str:
        """解释不确定性评分"""
        if uncertainty_score < 0.2:
            return "响应表述非常确定"
        if uncertainty_score < 0.4:
            return "响应表述相对确定"
        if uncertainty_score < 0.6:
            return "响应表述中等不确定"
        if uncertainty_score < 0.8:
            return "响应表述比较不确定"
        return "响应表述非常不确定"
