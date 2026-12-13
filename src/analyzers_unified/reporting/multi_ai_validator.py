#!/usr/bin/env python3
"""
多AI交叉验证系统 - Phase 7.7 组件
=====================

此模块实现多AI模型交叉验证功能，提高安全分析结果的准确性和可信度。

功能特性：
1. 集成多个AI模型 (Claude, GPT, Qwen)
2. 交叉验证分析结果
3. 置信度评估和一致性检查
4. 智能投票和结果融合
5. 误报减少和质量提升
"""

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Tuple, Union


# 日志配置
logger = logging.getLogger(__name__)


class AIModel(Enum):
    """AI模型枚举"""

    CLAUDE = "claude"
    GPT4 = "gpt4"
    GPT35 = "gpt3.5"
    QWEN = "qwen"
    LOCAL_MODEL = "local"


class ValidationStatus(Enum):
    """验证状态"""

    PENDING = auto()
    IN_PROGRESS = auto()
    COMPLETED = auto()
    FAILED = auto()
    SKIPPED = auto()


class ConsensusLevel(Enum):
    """一致性级别"""

    UNANIMOUS = "unanimous"  # 全体一致
    MAJORITY = "majority"  # 多数一致
    SPLIT = "split"  # 意见分歧
    INCONCLUSIVE = "inconclusive"  # 无法确定


@dataclass
class AIModelResponse:
    """AI模型响应"""

    model: AIModel
    response_text: str
    confidence: float
    processing_time: float
    validation_result: Dict[str, Any]
    error: Optional[str] = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class ValidationResult:
    """验证结果"""

    finding_id: str
    validation_timestamp: datetime
    participating_models: List[AIModel]
    model_responses: List[AIModelResponse]

    # 一致性分析
    consensus_level: ConsensusLevel
    agreement_score: float  # 0.0-1.0

    # 综合评估
    overall_confidence: float
    validated_severity: str
    validated_type: str
    is_likely_false_positive: bool

    # 详细分析
    vulnerability_confirmed: bool
    poc_quality_score: float
    exploitation_feasibility: float
    business_impact_score: float

    # 推荐行动
    recommended_action: str
    priority_level: str

    # 统计信息
    total_processing_time: float
    validation_quality_score: float


class MultiAIValidator:
    """
    多AI交叉验证器
    =============

    使用多个AI模型对安全发现进行交叉验证，提高结果准确性。
    """

    def __init__(
        self, enabled_models: Optional[List[AIModel]] = None, validation_threshold: float = 0.7
    ):
        """
        初始化多AI验证器

        Args:
            enabled_models: 启用的AI模型列表
            validation_threshold: 验证通过阈值
        """
        self.enabled_models = enabled_models or [AIModel.CLAUDE, AIModel.GPT4, AIModel.QWEN]
        self.validation_threshold = validation_threshold

        # 模型客户端
        self._model_clients: Dict[AIModel, Any] = {}
        self._model_configs: Dict[AIModel, Dict[str, Any]] = {}

        # 验证统计
        self.validation_stats = {
            "total_validations": 0,
            "successful_validations": 0,
            "failed_validations": 0,
            "consensus_achieved": 0,
            "false_positives_detected": 0,
        }

        self._initialized = False
        logger.info(
            f"MultiAIValidator initialized with models: {[m.value for m in self.enabled_models]}"
        )

    async def initialize(self) -> None:
        """初始化AI模型客户端"""
        if self._initialized:
            return

        logger.info("Initializing AI model clients...")

        try:
            # 初始化每个启用的模型
            for model in self.enabled_models:
                await self._initialize_model_client(model)

            self._initialized = True
            logger.info(f"AI model clients initialized: {len(self._model_clients)} models ready")

        except Exception as e:
            logger.error(f"Failed to initialize AI model clients: {e}")
            raise

    async def validate_finding(
        self, finding: Dict[str, Any], poc_data: Optional[Dict[str, Any]] = None
    ) -> ValidationResult:
        """
        验证单个安全发现

        Args:
            finding: 安全发现数据
            poc_data: POC代码数据（可选）

        Returns:
            验证结果
        """
        await self.initialize()

        start_time = time.time()
        finding_id = finding.get("id", f"finding_{int(time.time())}")

        logger.debug(f"Starting validation for finding: {finding_id}")

        try:
            # 并行调用所有AI模型
            model_responses = await self._get_all_model_responses(finding, poc_data)

            # 分析一致性
            consensus_analysis = self._analyze_consensus(model_responses)

            # 计算综合结果
            overall_assessment = self._calculate_overall_assessment(
                model_responses, consensus_analysis
            )

            # 构建验证结果
            validation_result = ValidationResult(
                finding_id=finding_id,
                validation_timestamp=datetime.now(UTC),
                participating_models=self.enabled_models,
                model_responses=model_responses,
                consensus_level=consensus_analysis["consensus_level"],
                agreement_score=consensus_analysis["agreement_score"],
                overall_confidence=overall_assessment["confidence"],
                validated_severity=overall_assessment["severity"],
                validated_type=overall_assessment["type"],
                is_likely_false_positive=overall_assessment["is_false_positive"],
                vulnerability_confirmed=overall_assessment["vulnerability_confirmed"],
                poc_quality_score=overall_assessment.get("poc_quality", 0.0),
                exploitation_feasibility=overall_assessment.get("exploitation_feasibility", 0.0),
                business_impact_score=overall_assessment.get("business_impact", 0.0),
                recommended_action=overall_assessment["recommended_action"],
                priority_level=overall_assessment["priority"],
                total_processing_time=time.time() - start_time,
                validation_quality_score=self._calculate_validation_quality(
                    model_responses, consensus_analysis
                ),
            )

            # 更新统计
            self.validation_stats["total_validations"] += 1
            if validation_result.overall_confidence >= self.validation_threshold:
                self.validation_stats["successful_validations"] += 1

            if validation_result.consensus_level in [
                ConsensusLevel.UNANIMOUS,
                ConsensusLevel.MAJORITY,
            ]:
                self.validation_stats["consensus_achieved"] += 1

            if validation_result.is_likely_false_positive:
                self.validation_stats["false_positives_detected"] += 1

            logger.debug(
                f"Validation completed for {finding_id}: confidence={validation_result.overall_confidence:.2f}"
            )
            return validation_result

        except Exception as e:
            self.validation_stats["failed_validations"] += 1
            logger.error(f"Validation failed for finding {finding_id}: {e}")
            raise

    async def _get_all_model_responses(
        self, finding: Dict[str, Any], poc_data: Optional[Dict[str, Any]]
    ) -> List[AIModelResponse]:
        """并行获取所有AI模型的响应"""

        # 构建验证提示
        validation_prompt = self._build_validation_prompt(finding, poc_data)

        # 并行调用所有模型
        # 反欺骗: MockAIClient (无真实 AI 配置时的回退) 产 random 伪造验证结果, 不计入多模型
        # 共识 (否则伪造投票污染 consensus/overall_confidence)。无真实模型 → 共识诚实反映无验证。
        tasks = []
        skipped_mock = []
        for model in self.enabled_models:
            if model in self._model_clients:
                if isinstance(self._model_clients[model], MockAIClient):
                    skipped_mock.append(model.value)
                    continue
                task = self._query_model(model, validation_prompt, finding)
                tasks.append(task)
        if skipped_mock:
            logger.warning(
                "Skipping mock-backed models (no real AI configured), excluded from consensus: %s",
                skipped_mock,
            )

        # 等待所有响应
        responses = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理响应
        valid_responses = []
        for i, response in enumerate(responses):
            if isinstance(response, Exception):
                logger.warning(f"Model {self.enabled_models[i].value} failed: {response}")
                # 创建错误响应
                error_response = AIModelResponse(
                    model=self.enabled_models[i],
                    response_text="",
                    confidence=0.0,
                    processing_time=0.0,
                    validation_result={},
                    error=str(response),
                )
                valid_responses.append(error_response)
            else:
                valid_responses.append(response)

        return valid_responses

    async def _query_model(
        self, model: AIModel, prompt: str, finding: Dict[str, Any]
    ) -> AIModelResponse:
        """查询单个AI模型"""
        start_time = time.time()

        try:
            # 根据模型类型调用相应的客户端
            if model == AIModel.CLAUDE:
                response = await self._query_claude(prompt)
            elif model == AIModel.GPT4:
                response = await self._query_openai(prompt, "gpt-4")
            elif model == AIModel.GPT35:
                response = await self._query_openai(prompt, "gpt-3.5-turbo")
            elif model == AIModel.QWEN:
                response = await self._query_qwen(prompt)
            else:
                raise ValueError(f"Unsupported model: {model}")

            # 解析响应
            validation_result = self._parse_model_response(response, model)

            processing_time = time.time() - start_time

            return AIModelResponse(
                model=model,
                response_text=response,
                confidence=validation_result.get("confidence", 0.5),
                processing_time=processing_time,
                validation_result=validation_result,
            )

        except Exception as e:
            processing_time = time.time() - start_time
            logger.error(f"Failed to query {model.value}: {e}")

            return AIModelResponse(
                model=model,
                response_text="",
                confidence=0.0,
                processing_time=processing_time,
                validation_result={},
                error=str(e),
            )

    def _build_validation_prompt(
        self, finding: Dict[str, Any], poc_data: Optional[Dict[str, Any]]
    ) -> str:
        """构建验证提示"""

        prompt_parts = [
            "You are a security expert tasked with validating a security finding.",
            "Please analyze the following security finding and provide your assessment.",
            "",
            "=== SECURITY FINDING ===",
            f"Title: {finding.get('title', 'Unknown')}",
            f"Type: {finding.get('type', 'Unknown')}",
            f"Severity: {finding.get('severity', 'Unknown')}",
            f"Description: {finding.get('description', 'No description')}",
            f"Location: {finding.get('location', 'Unknown')}",
        ]

        # 添加证据信息
        evidence = finding.get("evidence", [])
        if evidence:
            prompt_parts.extend(
                [
                    "",
                    "=== EVIDENCE ===",
                ]
            )
            for i, item in enumerate(evidence[:3]):  # 限制显示前3个证据
                if isinstance(item, dict):
                    prompt_parts.append(f"{i + 1}. {item.get('description', str(item))}")
                else:
                    prompt_parts.append(f"{i + 1}. {item!s}")

        # 添加POC信息
        if poc_data:
            prompt_parts.extend(
                [
                    "",
                    "=== PROOF OF CONCEPT ===",
                    f"Language: {poc_data.get('language', 'Unknown')}",
                    f"Description: {poc_data.get('description', 'No description')}",
                    "",
                    "POC Code (first 500 chars):",
                    (
                        poc_data.get("poc_code", "")[:500] + "..."
                        if len(poc_data.get("poc_code", "")) > 500
                        else poc_data.get("poc_code", "")
                    ),
                ]
            )

        prompt_parts.extend(
            [
                "",
                "=== VALIDATION REQUIREMENTS ===",
                "Please provide your assessment in the following JSON format:",
                "{",
                '  "confidence": 0.85,  // Your confidence in this finding (0.0-1.0)',
                '  "severity_assessment": "HIGH",  // Your assessment of severity (LOW/MEDIUM/HIGH/CRITICAL)',
                '  "type_confirmed": true,  // Whether you confirm the vulnerability type',
                '  "false_positive_likelihood": 0.1,  // Likelihood this is a false positive (0.0-1.0)',
                '  "exploitation_feasibility": 0.8,  // How feasible is exploitation (0.0-1.0)',
                '  "business_impact": 0.7,  // Potential business impact (0.0-1.0)',
                '  "poc_quality": 0.9,  // Quality of the POC if provided (0.0-1.0)',
                '  "recommended_action": "immediate_fix",  // immediate_fix/scheduled_fix/investigate/dismiss',
                '  "priority": "high",  // low/medium/high/critical',
                '  "reasoning": "Detailed explanation of your assessment",',
                '  "additional_notes": "Any additional observations or recommendations"',
                "}",
                "",
                "Focus on:",
                "1. Technical accuracy of the finding",
                "2. Realistic exploitation scenarios",
                "3. Actual business risk",
                "4. Quality of evidence provided",
                "5. Potential for false positives",
            ]
        )

        return "\n".join(prompt_parts)

    async def _initialize_model_client(self, model: AIModel) -> None:
        """初始化单个模型客户端"""
        try:
            if model == AIModel.CLAUDE:
                # 尝试导入Claude客户端
                try:
                    from src.infrastructure.ai_clients.services.factory import create_ai_service

                    client = create_ai_service("anthropic")
                    self._model_clients[model] = client
                    logger.debug("Claude client initialized")
                except ImportError:
                    logger.warning("Claude client not available - using mock client")
                    self._model_clients[model] = MockAIClient("claude")

            elif model in [AIModel.GPT4, AIModel.GPT35]:
                # 尝试导入OpenAI客户端
                try:
                    from src.infrastructure.ai_clients.services.factory import create_ai_service

                    client = create_ai_service("openai")
                    self._model_clients[model] = client
                    logger.debug(f"OpenAI client initialized for {model.value}")
                except ImportError:
                    logger.warning(
                        f"OpenAI client not available for {model.value} - using mock client"
                    )
                    self._model_clients[model] = MockAIClient(model.value)

            elif model == AIModel.QWEN:
                # 尝试导入Qwen客户端
                try:
                    from src.infrastructure.ai_clients.services.factory import create_ai_service

                    client = create_ai_service("ollama")  # Qwen通常通过Ollama运行
                    self._model_clients[model] = client
                    logger.debug("Qwen client initialized")
                except ImportError:
                    logger.warning("Qwen client not available - using mock client")
                    self._model_clients[model] = MockAIClient("qwen")

        except Exception as e:
            logger.error(f"Failed to initialize {model.value} client: {e}")
            # 使用模拟客户端作为回退
            self._model_clients[model] = MockAIClient(model.value)

    async def _query_claude(self, prompt: str) -> str:
        """查询Claude模型"""
        client = self._model_clients[AIModel.CLAUDE]
        if isinstance(client, MockAIClient):
            return await client.generate_response(prompt)
        # 使用真实的Claude客户端
        try:
            response = await client.generate_response(prompt)
            return response
        except Exception as e:
            # 如果是同步方法，尝试直接调用
            return client.generate_response(prompt)

    async def _query_openai(self, prompt: str, model_name: str) -> str:
        """查询OpenAI模型"""
        model_enum = AIModel.GPT4 if "gpt-4" in model_name else AIModel.GPT35
        client = self._model_clients[model_enum]
        if isinstance(client, MockAIClient):
            return await client.generate_response(prompt)
        # 使用真实的OpenAI客户端
        try:
            response = await client.generate_response(prompt, model=model_name)
            return response
        except Exception as e:
            # 如果是同步方法，尝试直接调用
            return client.generate_response(prompt, model=model_name)

    async def _query_qwen(self, prompt: str) -> str:
        """查询Qwen模型"""
        client = self._model_clients[AIModel.QWEN]
        if isinstance(client, MockAIClient):
            return await client.generate_response(prompt)
        # 使用真实的Qwen客户端
        try:
            response = await client.generate_response(prompt)
            return response
        except Exception as e:
            # 如果是同步方法，尝试直接调用
            return client.generate_response(prompt)

    def _parse_model_response(self, response: str, model: AIModel) -> Dict[str, Any]:
        """解析模型响应"""
        try:
            # 尝试提取JSON
            import re

            json_pattern = r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}"
            matches = re.findall(json_pattern, response, re.DOTALL)

            if matches:
                # 尝试解析第一个匹配的JSON
                for match in matches:
                    try:
                        parsed = json.loads(match)
                        # 验证必需字段
                        if "confidence" in parsed:
                            return parsed
                    except json.JSONDecodeError:
                        continue

            # 如果没有找到有效JSON，尝试从文本中提取信息
            return self._extract_info_from_text(response)

        except Exception as e:
            logger.warning(f"Failed to parse response from {model.value}: {e}")
            return self._create_default_assessment()

    def _extract_info_from_text(self, text: str) -> Dict[str, Any]:
        """从文本中提取评估信息"""
        # 简化的文本解析逻辑
        assessment = self._create_default_assessment()

        text_lower = text.lower()

        # 置信度关键词
        if any(word in text_lower for word in ["high confidence", "very confident", "certain"]):
            assessment["confidence"] = 0.8
        elif any(word in text_lower for word in ["medium confidence", "somewhat confident"]):
            assessment["confidence"] = 0.6
        elif any(word in text_lower for word in ["low confidence", "uncertain", "unclear"]):
            assessment["confidence"] = 0.3

        # 严重性关键词
        if any(word in text_lower for word in ["critical", "severe", "high risk"]):
            assessment["severity_assessment"] = "CRITICAL"
        elif any(word in text_lower for word in ["high", "important"]):
            assessment["severity_assessment"] = "HIGH"
        elif any(word in text_lower for word in ["medium", "moderate"]):
            assessment["severity_assessment"] = "MEDIUM"
        elif any(word in text_lower for word in ["low", "minor"]):
            assessment["severity_assessment"] = "LOW"

        # 误报可能性
        if any(
            word in text_lower for word in ["false positive", "false alarm", "not a vulnerability"]
        ):
            assessment["false_positive_likelihood"] = 0.8
        elif any(word in text_lower for word in ["unlikely", "probably not"]):
            assessment["false_positive_likelihood"] = 0.3

        # 推荐行动
        if any(word in text_lower for word in ["immediate", "urgent", "fix now"]):
            assessment["recommended_action"] = "immediate_fix"
            assessment["priority"] = "critical"
        elif any(word in text_lower for word in ["schedule", "plan", "future"]):
            assessment["recommended_action"] = "scheduled_fix"
            assessment["priority"] = "medium"
        elif any(word in text_lower for word in ["investigate", "research", "analyze"]):
            assessment["recommended_action"] = "investigate"
            assessment["priority"] = "low"
        elif any(word in text_lower for word in ["dismiss", "ignore", "false"]):
            assessment["recommended_action"] = "dismiss"
            assessment["priority"] = "low"

        assessment["reasoning"] = text[:500]  # 保存前500字符作为推理

        return assessment

    def _create_default_assessment(self) -> Dict[str, Any]:
        """创建默认评估"""
        return {
            "confidence": 0.5,
            "severity_assessment": "MEDIUM",
            "type_confirmed": True,
            "false_positive_likelihood": 0.3,
            "exploitation_feasibility": 0.5,
            "business_impact": 0.5,
            "poc_quality": 0.5,
            "recommended_action": "investigate",
            "priority": "medium",
            "reasoning": "Default assessment due to parsing failure",
            "additional_notes": "Model response could not be properly parsed",
        }

    def _analyze_consensus(self, responses: List[AIModelResponse]) -> Dict[str, Any]:
        """分析AI模型间的一致性"""
        valid_responses = [r for r in responses if not r.error]

        if len(valid_responses) < 2:
            return {
                "consensus_level": ConsensusLevel.INCONCLUSIVE,
                "agreement_score": 0.0,
                "details": "Insufficient valid responses for consensus analysis",
            }

        # 提取关键指标
        confidences = [r.validation_result.get("confidence", 0.5) for r in valid_responses]
        severities = [
            r.validation_result.get("severity_assessment", "MEDIUM") for r in valid_responses
        ]
        false_positive_likelihoods = [
            r.validation_result.get("false_positive_likelihood", 0.3) for r in valid_responses
        ]

        # 计算一致性分数
        agreement_scores = []

        # 置信度一致性
        if confidences:
            confidence_variance = self._calculate_variance(confidences)
            confidence_agreement = max(0, 1.0 - confidence_variance)
            agreement_scores.append(confidence_agreement)

        # 严重性一致性
        severity_agreement = self._calculate_categorical_agreement(severities)
        agreement_scores.append(severity_agreement)

        # 误报评估一致性
        if false_positive_likelihoods:
            fp_variance = self._calculate_variance(false_positive_likelihoods)
            fp_agreement = max(0, 1.0 - fp_variance)
            agreement_scores.append(fp_agreement)

        # 总体一致性分数
        overall_agreement = (
            sum(agreement_scores) / len(agreement_scores) if agreement_scores else 0.0
        )

        # 确定一致性级别
        if overall_agreement >= 0.9:
            consensus_level = ConsensusLevel.UNANIMOUS
        elif overall_agreement >= 0.7:
            consensus_level = ConsensusLevel.MAJORITY
        elif overall_agreement >= 0.5:
            consensus_level = ConsensusLevel.SPLIT
        else:
            consensus_level = ConsensusLevel.INCONCLUSIVE

        return {
            "consensus_level": consensus_level,
            "agreement_score": overall_agreement,
            "details": {
                "confidence_agreement": agreement_scores[0] if len(agreement_scores) > 0 else 0,
                "severity_agreement": agreement_scores[1] if len(agreement_scores) > 1 else 0,
                "false_positive_agreement": agreement_scores[2] if len(agreement_scores) > 2 else 0,
                "valid_responses": len(valid_responses),
                "total_responses": len(responses),
            },
        }

    def _calculate_variance(self, values: List[float]) -> float:
        """计算方差"""
        if not values:
            return 1.0

        mean = sum(values) / len(values)
        variance = sum((x - mean) ** 2 for x in values) / len(values)
        return variance

    def _calculate_categorical_agreement(self, categories: List[str]) -> float:
        """计算分类变量的一致性"""
        if not categories:
            return 0.0

        # 计算最常见类别的比例
        from collections import Counter

        counter = Counter(categories)
        most_common_count = counter.most_common(1)[0][1]
        agreement = most_common_count / len(categories)

        return agreement

    def _calculate_overall_assessment(
        self, responses: List[AIModelResponse], consensus_analysis: Dict[str, Any]
    ) -> Dict[str, Any]:
        """计算综合评估结果"""
        valid_responses = [r for r in responses if not r.error]

        if not valid_responses:
            return {
                "confidence": 0.0,
                "severity": "UNKNOWN",
                "type": "UNKNOWN",
                "is_false_positive": True,
                "vulnerability_confirmed": False,
                "recommended_action": "investigate",
                "priority": "low",
            }

        # 加权平均（基于各模型的置信度）
        weights = [r.confidence for r in valid_responses]
        total_weight = sum(weights) if weights else 1.0

        def weighted_average(values: Any, weights: Any) -> float:
            if not values or not weights:
                return 0.0
            total_w = sum(weights)
            if total_w == 0:
                return sum(values) / len(values) if values else 0.0
            return sum(v * w for v, w in zip(values, weights)) / total_w

        # 计算加权指标
        confidences = [r.validation_result.get("confidence", 0.5) for r in valid_responses]
        overall_confidence = weighted_average(confidences, weights)

        exploitation_scores = [
            r.validation_result.get("exploitation_feasibility", 0.5) for r in valid_responses
        ]
        overall_exploitation = weighted_average(exploitation_scores, weights)

        business_impact_scores = [
            r.validation_result.get("business_impact", 0.5) for r in valid_responses
        ]
        overall_business_impact = weighted_average(business_impact_scores, weights)

        false_positive_scores = [
            r.validation_result.get("false_positive_likelihood", 0.3) for r in valid_responses
        ]
        overall_false_positive = weighted_average(false_positive_scores, weights)

        # 确定严重性（多数投票）
        severities = [
            r.validation_result.get("severity_assessment", "MEDIUM") for r in valid_responses
        ]
        severity_counts = {}
        for severity in severities:
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        validated_severity = (
            max(severity_counts, key=severity_counts.get) if severity_counts else "MEDIUM"
        )

        # 确定类型（多数投票）
        types = [r.validation_result.get("type_confirmed", True) for r in valid_responses]
        type_confirmed = sum(types) > len(types) / 2

        # 确定推荐行动
        actions = [
            r.validation_result.get("recommended_action", "investigate") for r in valid_responses
        ]
        action_counts = {}
        for action in actions:
            action_counts[action] = action_counts.get(action, 0) + 1
        recommended_action = (
            max(action_counts, key=action_counts.get) if action_counts else "investigate"
        )

        # 确定优先级
        priorities = [r.validation_result.get("priority", "medium") for r in valid_responses]
        priority_counts = {}
        for priority in priorities:
            priority_counts[priority] = priority_counts.get(priority, 0) + 1
        priority_level = (
            max(priority_counts, key=priority_counts.get) if priority_counts else "medium"
        )

        # 调整置信度（基于一致性）
        consensus_bonus = consensus_analysis["agreement_score"] * 0.2  # 最多增加20%
        adjusted_confidence = min(1.0, overall_confidence + consensus_bonus)

        return {
            "confidence": adjusted_confidence,
            "severity": validated_severity,
            "type": "CONFIRMED" if type_confirmed else "UNCONFIRMED",
            "is_false_positive": overall_false_positive > 0.6,
            "vulnerability_confirmed": overall_confidence > 0.6 and overall_false_positive < 0.4,
            "exploitation_feasibility": overall_exploitation,
            "business_impact": overall_business_impact,
            "recommended_action": recommended_action,
            "priority": priority_level,
        }

    def _calculate_validation_quality(
        self, responses: List[AIModelResponse], consensus_analysis: Dict[str, Any]
    ) -> float:
        """计算验证质量分数"""
        quality_factors = []

        # 1. 响应完整性
        valid_responses = [r for r in responses if not r.error]
        response_completeness = len(valid_responses) / len(responses) if responses else 0
        quality_factors.append(response_completeness)

        # 2. 一致性分数
        quality_factors.append(consensus_analysis["agreement_score"])

        # 3. 平均置信度
        if valid_responses:
            avg_confidence = sum(r.confidence for r in valid_responses) / len(valid_responses)
            quality_factors.append(avg_confidence)
        else:
            quality_factors.append(0.0)

        # 4. 响应质量（基于响应长度和结构）
        response_quality_scores = []
        for response in valid_responses:
            quality = 0.5  # 基础分数

            # 检查响应长度
            response_length = len(response.response_text)
            if response_length > 500:
                quality += 0.2
            elif response_length > 200:
                quality += 0.1

            # 检查验证结果的完整性
            validation_result = response.validation_result
            required_fields = ["confidence", "severity_assessment", "recommended_action"]
            field_completeness = sum(
                1 for field in required_fields if field in validation_result
            ) / len(required_fields)
            quality += field_completeness * 0.3

            response_quality_scores.append(min(1.0, quality))

        avg_response_quality = (
            sum(response_quality_scores) / len(response_quality_scores)
            if response_quality_scores
            else 0
        )
        quality_factors.append(avg_response_quality)

        # 计算总体质量分数
        return sum(quality_factors) / len(quality_factors)

    def get_validation_statistics(self) -> Dict[str, Any]:
        """获取验证统计信息"""
        total = self.validation_stats["total_validations"]

        return {
            "total_validations": total,
            "successful_validations": self.validation_stats["successful_validations"],
            "failed_validations": self.validation_stats["failed_validations"],
            "success_rate": (
                self.validation_stats["successful_validations"] / total if total > 0 else 0
            ),
            "consensus_rate": (
                self.validation_stats["consensus_achieved"] / total if total > 0 else 0
            ),
            "false_positive_detection_rate": (
                self.validation_stats["false_positives_detected"] / total if total > 0 else 0
            ),
            "enabled_models": [model.value for model in self.enabled_models],
            "validation_threshold": self.validation_threshold,
        }


class MockAIClient:
    """模拟AI客户端，用于测试和回退"""

    def __init__(self, model_name: str) -> None:
        self.model_name = model_name

    async def generate_response(self, prompt: str, **kwargs: Any) -> str:
        """生成回退响应 (无真实 AI 时)。

        反欺骗止血: 原用 random.uniform/random.choice 伪造 confidence/severity/
        false_positive/exploitation_feasibility 等验证评分 → 经 multi_ai_validator 当作真实模型
        投票污染共识, 违反"禁止伪造结果"铁律。止血后: 返回诚实 unavailable 标记 (无 random),
        且 validator 已将 MockAIClient-backed 模型排除出共识 (见 _get_all_model_responses)。
        """
        return json.dumps(
            {
                "backend_status": "unavailable",
                "confidence": None,
                "type_confirmed": None,
                "reasoning": f"Mock fallback for {self.model_name}: no real AI configured; "
                "excluded from consensus (anti-deception)",
            },
            ensure_ascii=False,
            indent=2,
        )
