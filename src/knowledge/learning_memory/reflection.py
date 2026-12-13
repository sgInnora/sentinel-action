"""
Self-Reflection System
--------------------

自反思系统模块 - 用于分析学习经验、提取模式和优化知识与策略。

此模块提供了一个反思系统，可以分析过去的经验，识别模式，评估决策，
并生成改进建议来优化系统的学习和决策能力。
"""

import asyncio
import json
import logging
import os
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from ..knowledge_base import KnowledgeCategory, KnowledgeEntry, KnowledgeManager, KnowledgeSource
from .memory import LearningMemory
from .models import ExperienceType, LearningExperience, LearningOutcome


# 设置日志
logger = logging.getLogger(__name__)


@dataclass
class ReflectionResult:
    """反思结果数据类"""

    id: str
    """唯一标识符"""

    patterns: List[Dict[str, Any]]
    """识别的模式列表"""

    insights: List[str]
    """从经验中得出的洞察"""

    recommendations: List[Dict[str, Any]]
    """改进建议"""

    metrics: Dict[str, Any]
    """性能指标"""

    experience_count: int
    """分析的经验数量"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """反思时间"""

    @classmethod
    def create(
        cls,
        patterns: List[Dict[str, Any]],
        insights: List[str],
        recommendations: List[Dict[str, Any]],
        metrics: Dict[str, Any],
        experience_count: int,
    ) -> "ReflectionResult":
        """
        创建新的反思结果

        Args:
            patterns: 识别的模式
            insights: 从经验中得出的洞察
            recommendations: 改进建议
            metrics: a性能指标
            experience_count: 分析的经验数量

        Returns:
            新的ReflectionResult实例
        """
        reflection_id = str(uuid.uuid4())

        return cls(
            id=reflection_id,
            patterns=patterns,
            insights=insights,
            recommendations=recommendations,
            metrics=metrics,
            experience_count=experience_count,
        )

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "id": self.id,
            "patterns": self.patterns,
            "insights": self.insights,
            "recommendations": self.recommendations,
            "metrics": self.metrics,
            "experience_count": self.experience_count,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ReflectionResult":
        """从字典创建实例"""
        return cls(
            id=data["id"],
            patterns=data["patterns"],
            insights=data["insights"],
            recommendations=data["recommendations"],
            metrics=data["metrics"],
            experience_count=data["experience_count"],
            created_at=data.get("created_at", datetime.now().isoformat()),
        )


class SelfReflection:
    """自反思系统，用于分析和优化学习过程"""

    def __init__(
        self,
        learning_memory: LearningMemory,
        knowledge_manager: Optional[KnowledgeManager] = None,
        reflection_interval: timedelta = timedelta(days=1),
        min_experiences_for_reflection: int = 10,
        storage_path: Optional[str] = None,
        ai_service: Optional[Any] = None,  # 可选的AI服务，用于高级反思
    ):
        """
        初始化自反思系统

        Args:
            learning_memory: 学习记忆系统
            knowledge_manager: 知识管理器（可选）
            reflection_interval: 反思间隔时间
            min_experiences_for_reflection: 开始反思所需的最小经验数量
            storage_path: 反思结果存储路径（可选）
            ai_service: 用于高级反思的AI服务（可选）
        """
        self.learning_memory = learning_memory
        self.knowledge_manager = knowledge_manager
        self.reflection_interval = reflection_interval
        self.min_experiences_for_reflection = min_experiences_for_reflection
        self.storage_path = storage_path
        self.ai_service = ai_service

        # 内存存储
        self.reflection_results: Dict[str, ReflectionResult] = {}
        self.last_reflection_time: Optional[datetime] = None

        logger.info("初始化自反思系统")

    async def initialize(self) -> None:
        """
        初始化并加载反思结果（如果有）

        Raises:
            Exception: 初始化错误
        """
        try:
            # 加载反思结果
            if self.storage_path and os.path.exists(self.storage_path):
                await self._load_reflection_results()

            logger.info(f"自反思系统初始化完成，加载了 {len(self.reflection_results)} 条反思结果")

        except Exception as e:
            logger.error(f"初始化自反思系统失败: {e!s}")
            raise

    async def _load_reflection_results(self) -> None:
        """
        从存储加载反思结果

        Raises:
            Exception: 加载错误
        """
        try:
            if not os.path.exists(self.storage_path):
                logger.warning(f"存储路径 {self.storage_path} 不存在，跳过加载")
                return

            with open(self.storage_path, encoding="utf-8") as f:
                data = json.load(f)

            # 加载反思结果
            results_data = data.get("reflection_results", {})
            self.reflection_results = {
                result_id: ReflectionResult.from_dict(result_data)
                for result_id, result_data in results_data.items()
            }

            # 加载上次反思时间
            if "last_reflection_time" in data:
                self.last_reflection_time = datetime.fromisoformat(data["last_reflection_time"])

            logger.info(f"从 {self.storage_path} 加载了 {len(self.reflection_results)} 条反思结果")

        except Exception as e:
            logger.error(f"加载反思结果失败: {e!s}")
            raise

    async def _save_reflection_results(self) -> None:
        """
        保存反思结果到存储

        Raises:
            Exception: 保存错误
        """
        if not self.storage_path:
            return

        try:
            # 创建目录（如果不存在）
            os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)

            # 准备数据
            data = {
                "reflection_results": {
                    result_id: result.to_dict()
                    for result_id, result in self.reflection_results.items()
                },
                "last_reflection_time": (
                    self.last_reflection_time.isoformat() if self.last_reflection_time else None
                ),
                "last_updated": datetime.now().isoformat(),
            }

            # 保存到文件
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.debug(
                f"已将 {len(self.reflection_results)} 条反思结果保存到 {self.storage_path}"
            )

        except Exception as e:
            logger.error(f"保存反思结果失败: {e!s}")
            raise

    async def should_reflect(self) -> bool:
        """
        检查是否应该执行反思

        Returns:
            如果应该执行反思则为True，否则为False
        """
        # 检查经验数量
        exp_count = await self.learning_memory.count_experiences()
        if exp_count < self.min_experiences_for_reflection:
            logger.debug(
                f"经验数量不足，跳过反思 ({exp_count}/{self.min_experiences_for_reflection})"
            )
            return False

        # 检查时间间隔
        if self.last_reflection_time:
            time_since_last = datetime.now() - self.last_reflection_time
            if time_since_last < self.reflection_interval:
                logger.debug(
                    f"距离上次反思时间不足，跳过反思 ({time_since_last} < {self.reflection_interval})"
                )
                return False

        return True

    async def reflect(self) -> Optional[ReflectionResult]:
        """
        执行反思过程，分析经验并提取洞察

        Returns:
            反思结果，如果无法反思则为None

        Raises:
            Exception: 反思错误
        """
        try:
            # 检查是否应该反思
            if not await self.should_reflect():
                return None

            logger.info("开始执行反思过程...")

            # 获取所有经验
            all_experiences = []
            for exp_type in ExperienceType:
                experiences = await self.learning_memory.get_experiences_by_type(exp_type)
                all_experiences.extend(experiences)

            # 如果没有经验，跳过反思
            if not all_experiences:
                logger.warning("没有经验可供反思")
                return None

            logger.info(f"反思基于 {len(all_experiences)} 条经验")

            # 分析模式
            patterns = await self._analyze_patterns(all_experiences)

            # 提取洞察
            insights = await self._extract_insights(all_experiences, patterns)

            # 生成建议
            recommendations = await self._generate_recommendations(
                all_experiences, patterns, insights
            )

            # 计算指标
            metrics = await self._calculate_metrics(all_experiences)

            # 创建反思结果
            result = ReflectionResult.create(
                patterns=patterns,
                insights=insights,
                recommendations=recommendations,
                metrics=metrics,
                experience_count=len(all_experiences),
            )

            # 存储结果
            self.reflection_results[result.id] = result
            self.last_reflection_time = datetime.now()

            # 保存结果
            await self._save_reflection_results()

            # 更新知识库（如果可用）
            if self.knowledge_manager:
                await self._update_knowledge_from_reflection(result)

            logger.info(
                f"反思完成，生成了 {len(patterns)} 个模式、{len(insights)} 条洞察和 {len(recommendations)} 条建议"
            )

            return result

        except Exception as e:
            logger.error(f"执行反思过程失败: {e!s}")
            raise

    async def _analyze_patterns(
        self, experiences: List[LearningExperience]
    ) -> List[Dict[str, Any]]:
        """
        分析经验中的模式

        Args:
            experiences: 要分析的经验列表

        Returns:
            识别的模式列表
        """
        patterns = []

        # 按类型分组的经验成功率
        type_success_rates = self._calculate_success_rates_by_type(experiences)
        for exp_type, rate_data in type_success_rates.items():
            if rate_data["total"] >= 5:  # 需要足够的样本
                patterns.append(
                    {
                        "type": "success_rate",
                        "experience_type": exp_type,
                        "success_rate": rate_data["success_rate"],
                        "sample_size": rate_data["total"],
                        "confidence": min(1.0, rate_data["total"] / 20),  # 样本越多越有信心
                        "description": f"{exp_type}类型经验的成功率为{rate_data['success_rate']:.1%} (样本数: {rate_data['total']})",
                    }
                )

        # 常见标签组合
        tag_combinations = self._find_common_tag_combinations(experiences)
        for combo, count in tag_combinations.items():
            if count >= 3 and len(combo.split("+")) >= 2:  # 至少3个样本和2个标签
                patterns.append(
                    {
                        "type": "tag_combination",
                        "tags": combo.split("+"),
                        "frequency": count,
                        "description": f"标签组合 '{combo}' 出现了{count}次",
                    }
                )

        # 相关动作模式
        action_patterns = self._find_action_patterns(experiences)
        for action_pattern in action_patterns:
            patterns.append(
                {
                    "type": "action_sequence",
                    "actions": action_pattern["actions"],
                    "frequency": action_pattern["frequency"],
                    "success_rate": action_pattern["success_rate"],
                    "description": f"动作序列 '{' -> '.join(action_pattern['actions'])}' "
                    f"出现{action_pattern['frequency']}次，成功率为{action_pattern['success_rate']:.1%}",
                }
            )

        # 根据AI服务的高级分析（如果可用）
        if self.ai_service and len(experiences) >= 20:
            try:
                ai_patterns = await self._ai_pattern_analysis(experiences)
                patterns.extend(ai_patterns)
            except Exception as e:
                logger.warning(f"AI模式分析失败: {e!s}")

        return patterns

    def _calculate_success_rates_by_type(
        self, experiences: List[LearningExperience]
    ) -> Dict[str, Dict[str, Any]]:
        """
        计算各类型经验的成功率

        Args:
            experiences: 经验列表

        Returns:
            各类型经验的成功率数据
        """
        results = {}

        # 初始化各类型的计数器
        for exp_type in ExperienceType:
            results[exp_type.value] = {
                "total": 0,
                "success": 0,
                "failure": 0,
                "partial": 0,
                "success_rate": 0.0,
            }

        # 统计各类型的成功和失败次数
        for exp in experiences:
            type_value = exp.type.value
            results[type_value]["total"] += 1

            if exp.outcome == LearningOutcome.SUCCESS:
                results[type_value]["success"] += 1
            elif exp.outcome == LearningOutcome.FAILURE:
                results[type_value]["failure"] += 1
            elif exp.outcome == LearningOutcome.PARTIAL_SUCCESS:
                results[type_value]["partial"] += 1

        # 计算成功率
        for type_value, data in results.items():
            if data["total"] > 0:
                # 部分成功算作0.5个成功
                success_count = data["success"] + (data["partial"] * 0.5)
                data["success_rate"] = success_count / data["total"]

        return results

    def _find_common_tag_combinations(
        self, experiences: List[LearningExperience]
    ) -> Dict[str, int]:
        """
        查找常见的标签组合

        Args:
            experiences: 经验列表

        Returns:
            标签组合及其出现频率
        """
        combinations = Counter()

        for exp in experiences:
            # 跳过没有标签或只有一个标签的经验
            if len(exp.tags) <= 1:
                continue

            # 生成所有可能的标签组合（2个或更多标签）
            tags = sorted(set(exp.tags))  # 去重并排序
            for i in range(2, len(tags) + 1):
                for subset in self._get_combinations(tags, i):
                    combo = "+".join(sorted(subset))  # 标准化组合格式
                    combinations[combo] += 1

        # 只返回频率较高的组合
        return {combo: count for combo, count in combinations.items() if count >= 3}

    def _get_combinations(self, items: List[str], length: int) -> List[List[str]]:
        """
        生成固定长度的组合

        Args:
            items: 项目列表
            length: 组合长度

        Returns:
            组合列表
        """
        if length == 0:
            return [[]]

        if not items:
            return []

        result = []
        for i in range(len(items)):
            # 选择当前项，并从剩余项中选择length-1个
            current = items[i]
            rest = items[i + 1 :]

            for c in self._get_combinations(rest, length - 1):
                result.append([current] + c)

        return result

    def _find_action_patterns(self, experiences: List[LearningExperience]) -> List[Dict[str, Any]]:
        """
        查找动作序列模式

        Args:
            experiences: 经验列表

        Returns:
            动作模式列表
        """
        # 统计连续动作出现的频率
        action_sequences = defaultdict(lambda: {"count": 0, "success": 0, "failure": 0})

        for exp in experiences:
            # 需要至少2个动作才能形成模式
            if len(exp.actions_taken) < 2:
                continue

            # 提取连续动作对
            for i in range(len(exp.actions_taken) - 1):
                seq = (
                    self._normalize_action(exp.actions_taken[i]),
                    self._normalize_action(exp.actions_taken[i + 1]),
                )

                seq_key = f"{seq[0]}|{seq[1]}"
                action_sequences[seq_key]["count"] += 1

                if exp.outcome == LearningOutcome.SUCCESS:
                    action_sequences[seq_key]["success"] += 1
                elif exp.outcome == LearningOutcome.FAILURE:
                    action_sequences[seq_key]["failure"] += 1

        # 转换为列表格式
        result = []
        for seq_key, data in action_sequences.items():
            if data["count"] >= 3:  # 至少出现3次
                actions = seq_key.split("|")
                success_rate = data["success"] / data["count"] if data["count"] > 0 else 0

                result.append(
                    {"actions": actions, "frequency": data["count"], "success_rate": success_rate}
                )

        # 按频率排序
        result.sort(key=lambda x: x["frequency"], reverse=True)

        # 只返回前20个模式
        return result[:20]

    def _normalize_action(self, action: str) -> str:
        """
        标准化动作描述，移除过于具体的细节

        Args:
            action: 动作描述

        Returns:
            标准化后的动作
        """
        # 这里可以实现复杂的标准化逻辑，这只是一个简单示例
        return action.split(" ")[0].lower() if action else ""

    async def _ai_pattern_analysis(
        self, experiences: List[LearningExperience]
    ) -> List[Dict[str, Any]]:
        """
        使用AI服务进行高级模式分析

        Args:
            experiences: 经验列表

        Returns:
            AI识别的模式列表
        """
        if not self.ai_service:
            return []

        try:
            # 准备经验数据（限制数量以避免超出提示词大小限制）
            sample_size = min(50, len(experiences))
            samples = experiences[-sample_size:]  # 使用最近的经验

            # 将经验转换为简化格式
            exp_data = [
                {
                    "id": exp.id,
                    "type": exp.type.value,
                    "actions": exp.actions_taken,
                    "outcome": exp.outcome.value,
                    "lessons": exp.lessons,
                    "tags": exp.tags,
                }
                for exp in samples
            ]

            # 构建提示词
            prompt = f"""
分析以下{len(exp_data)}条学习经验，识别重要模式和趋势。关注成功和失败之间的差异、
常见的动作序列以及可能的因果关系。返回JSON格式的结果，包含以下类型的模式：

1. 成功因素：导致成功的关键因素
2. 失败原因：导致失败的常见原因
3. 改进机会：可以提高成功率的方向

经验数据：
{json.dumps(exp_data, indent=2, ensure_ascii=False)}

仅返回JSON格式的分析结果，不要包含其他文本。每个识别的模式应包含：
- type: 模式类型（success_factor, failure_cause, improvement_opportunity）
- description: 模式描述
- confidence: 置信度（0.0到1.0）
- supporting_evidence: 支持该模式的证据
            """

            # 调用AI服务
            response = await self.ai_service.generate(prompt)

            # 解析响应
            try:
                result = json.loads(response)
                return result.get("patterns", [])
            except json.JSONDecodeError:
                logger.warning("AI服务返回的结果不是有效的JSON格式")
                return []

        except Exception as e:
            logger.error(f"AI模式分析失败: {e!s}")
            return []

    async def _extract_insights(
        self, experiences: List[LearningExperience], patterns: List[Dict[str, Any]]
    ) -> List[str]:
        """
        从经验和模式中提取洞察

        Args:
            experiences: 经验列表
            patterns: 识别的模式

        Returns:
            洞察列表
        """
        insights = []

        # 从模式中提取洞察
        for pattern in patterns:
            if pattern["type"] == "success_rate":
                exp_type = pattern["experience_type"]
                rate = pattern["success_rate"]

                if rate >= 0.8:
                    insights.append(f"{exp_type}类型的任务具有高成功率({rate:.1%})，应该优先执行。")
                elif rate <= 0.4:
                    insights.append(f"{exp_type}类型的任务成功率较低({rate:.1%})，需要改进。")

            elif pattern["type"] == "action_sequence" and pattern["frequency"] >= 5:
                actions = pattern["actions"]
                success_rate = pattern["success_rate"]

                if success_rate >= 0.7:
                    insights.append(
                        f"动作序列'{' -> '.join(actions)}'通常导致成功，可以作为最佳实践。"
                    )
                elif success_rate <= 0.3:
                    insights.append(f"动作序列'{' -> '.join(actions)}'通常导致失败，应该避免。")

        # 分析高频失败
        failure_patterns = self._analyze_failure_patterns(experiences)
        for failure_pattern in failure_patterns:
            insights.append(f"失败模式: {failure_pattern}")

        # 分析成功经验的共同特征
        success_insights = self._analyze_success_characteristics(experiences)
        insights.extend(success_insights)

        # 使用AI生成洞察（如果可用）
        if self.ai_service and patterns:
            try:
                ai_insights = await self._ai_generate_insights(patterns, experiences)
                for insight in ai_insights:
                    if insight not in insights:
                        insights.append(insight)
            except Exception as e:
                logger.warning(f"AI洞察生成失败: {e!s}")

        return insights

    def _analyze_failure_patterns(self, experiences: List[LearningExperience]) -> List[str]:
        """
        分析失败经验的模式

        Args:
            experiences: 经验列表

        Returns:
            失败模式描述列表
        """
        # 提取失败经验
        failures = [exp for exp in experiences if exp.outcome == LearningOutcome.FAILURE]

        if not failures:
            return []

        # 分析失败原因
        failure_reasons = []
        for exp in failures:
            for lesson in exp.lessons:
                if "失败" in lesson or "问题" in lesson or "错误" in lesson:
                    failure_reasons.append(lesson)

        # 统计频率
        reason_counter = Counter(failure_reasons)

        # 返回频率最高的几个原因
        top_reasons = reason_counter.most_common(5)

        return [f"'{reason}' (出现{count}次)" for reason, count in top_reasons if count >= 2]

    def _analyze_success_characteristics(self, experiences: List[LearningExperience]) -> List[str]:
        """
        分析成功经验的共同特征

        Args:
            experiences: 经验列表

        Returns:
            成功特征描述列表
        """
        # 提取成功经验
        successes = [exp for exp in experiences if exp.outcome == LearningOutcome.SUCCESS]

        if len(successes) < 5:  # 需要足够的样本
            return []

        # 分析成功经验的标签
        all_tags = []
        for exp in successes:
            all_tags.extend(exp.tags)

        # 计算标签频率
        tag_counter = Counter(all_tags)

        # 找出高频标签
        common_tags = [tag for tag, count in tag_counter.most_common() if count >= 3]

        if not common_tags:
            return []

        # 生成洞察
        return [f"成功经验通常与以下标签相关: {', '.join(common_tags[:5])}。"]

    async def _ai_generate_insights(
        self, patterns: List[Dict[str, Any]], experiences: List[LearningExperience]
    ) -> List[str]:
        """
        使用AI生成洞察

        Args:
            patterns: 识别的模式
            experiences: 经验列表

        Returns:
            AI生成的洞察列表
        """
        if not self.ai_service:
            return []

        try:
            # 准备数据
            success_count = len(
                [exp for exp in experiences if exp.outcome == LearningOutcome.SUCCESS]
            )
            failure_count = len(
                [exp for exp in experiences if exp.outcome == LearningOutcome.FAILURE]
            )
            total_count = len(experiences)

            success_rate = success_count / total_count if total_count > 0 else 0

            # 构建提示词
            prompt = f"""
基于以下模式和统计数据，生成5-8条有关系统性能和学习过程的深刻洞察。
这些洞察应该是具体的、可操作的，并能帮助改进系统的决策和学习能力。

总体统计：
- 经验总数: {total_count}
- 成功经验: {success_count} ({success_rate:.1%})
- 失败经验: {failure_count} ({1 - success_rate:.1%})

识别的模式:
{json.dumps(patterns, indent=2, ensure_ascii=False)}

返回一个洞察列表，每个洞察是一个简洁的句子，不超过100字。
这些洞察应该深入、非显而易见，并提供真正的价值。
仅返回洞察列表，不要包含其他文本。
            """

            # 调用AI服务
            response = await self.ai_service.generate(prompt)

            # 解析响应
            # 尝试解析为JSON
            try:
                result = json.loads(response)
                if isinstance(result, list):
                    return result
                if isinstance(result, dict) and "insights" in result:
                    return result["insights"]
            except json.JSONDecodeError:
                pass

            # 如果不是JSON，尝试按行分割
            lines = [line.strip() for line in response.split("\n") if line.strip()]

            # 规范化洞察（移除项目符号等）
            insights = []
            for line in lines:
                # 移除项目符号
                clean_line = line
                for prefix in [
                    "- ",
                    "• ",
                    "* ",
                    "1. ",
                    "2. ",
                    "3. ",
                    "4. ",
                    "5. ",
                    "6. ",
                    "7. ",
                    "8. ",
                    "9. ",
                    "10. ",
                ]:
                    if clean_line.startswith(prefix):
                        clean_line = clean_line[len(prefix) :]
                        break

                if clean_line:
                    insights.append(clean_line)

            return insights

        except Exception as e:
            logger.error(f"AI洞察生成失败: {e!s}")
            return []

    async def _generate_recommendations(
        self,
        experiences: List[LearningExperience],
        patterns: List[Dict[str, Any]],
        insights: List[str],
    ) -> List[Dict[str, Any]]:
        """
        基于模式和洞察生成改进建议

        Args:
            experiences: 经验列表
            patterns: 识别的模式
            insights: 提取的洞察

        Returns:
            建议列表
        """
        recommendations = []

        # 从成功率模式生成建议
        for pattern in patterns:
            if pattern["type"] == "success_rate" and pattern["success_rate"] < 0.5:
                exp_type = pattern["experience_type"]
                recommendations.append(
                    {
                        "type": "improvement",
                        "target_area": exp_type,
                        "recommendation": f"提高{exp_type}类型任务的成功率",
                        "actions": [
                            f"分析{exp_type}类型任务的失败原因",
                            f"开发针对{exp_type}类型任务的专用策略",
                            f"增加{exp_type}类型任务的知识积累",
                        ],
                        "priority": "high" if pattern["success_rate"] < 0.3 else "medium",
                        "expected_impact": "显著提高整体成功率",
                    }
                )

        # 从失败经验中提取建议
        failure_recommendations = self._generate_failure_recommendations(experiences)
        recommendations.extend(failure_recommendations)

        # 从洞察中提取建议
        for insight in insights:
            if "应该避免" in insight or "成功率较低" in insight:
                action = insight.replace("应该避免", "避免").replace("成功率较低", "改进")
                recommendations.append(
                    {
                        "type": "avoidance",
                        "target_area": "process",
                        "recommendation": "基于洞察改进流程",
                        "actions": [action],
                        "priority": "medium",
                        "expected_impact": "减少常见错误",
                    }
                )
            elif "最佳实践" in insight or "导致成功" in insight:
                action = insight.replace("可以作为最佳实践", "作为标准流程").replace(
                    "通常导致成功", "优先采用"
                )
                recommendations.append(
                    {
                        "type": "standardization",
                        "target_area": "process",
                        "recommendation": "标准化成功流程",
                        "actions": [action],
                        "priority": "high",
                        "expected_impact": "提高整体成功率",
                    }
                )

        # 使用AI生成建议（如果可用）
        if self.ai_service and (patterns or insights):
            try:
                ai_recommendations = await self._ai_generate_recommendations(
                    patterns, insights, experiences
                )
                recommendations.extend(ai_recommendations)
            except Exception as e:
                logger.warning(f"AI建议生成失败: {e!s}")

        return recommendations

    def _generate_failure_recommendations(
        self, experiences: List[LearningExperience]
    ) -> List[Dict[str, Any]]:
        """
        从失败经验中生成建议

        Args:
            experiences: 经验列表

        Returns:
            建议列表
        """
        recommendations = []

        # 获取失败经验
        failures = [exp for exp in experiences if exp.outcome == LearningOutcome.FAILURE]

        if not failures:
            return recommendations

        # 按类型分组失败
        failures_by_type = defaultdict(list)
        for exp in failures:
            failures_by_type[exp.type.value].append(exp)

        # 对于每种有多个失败的类型，生成建议
        for exp_type, exps in failures_by_type.items():
            if len(exps) >= 3:  # 至少3个失败实例
                # 提取常见教训
                all_lessons = []
                for exp in exps:
                    all_lessons.extend(exp.lessons)

                # 计算教训频率
                lesson_counter = Counter(all_lessons)
                common_lessons = [
                    lesson for lesson, count in lesson_counter.most_common(3) if count >= 2
                ]

                if common_lessons:
                    actions = [f"针对'{lesson}'实施改进措施" for lesson in common_lessons]

                    recommendations.append(
                        {
                            "type": "failure_prevention",
                            "target_area": exp_type,
                            "recommendation": f"减少{exp_type}类型任务中的常见失败",
                            "actions": actions,
                            "priority": "high" if len(exps) >= 5 else "medium",
                            "expected_impact": "减少重复性失败",
                        }
                    )

        return recommendations

    async def _ai_generate_recommendations(
        self,
        patterns: List[Dict[str, Any]],
        insights: List[str],
        experiences: List[LearningExperience],
    ) -> List[Dict[str, Any]]:
        """
        使用AI生成建议

        Args:
            patterns: 识别的模式
            insights: 提取的洞察
            experiences: 经验列表

        Returns:
            AI生成的建议列表
        """
        if not self.ai_service:
            return []

        try:
            # 准备数据
            exp_types = set(exp.type.value for exp in experiences)
            failure_count = len(
                [exp for exp in experiences if exp.outcome == LearningOutcome.FAILURE]
            )
            total_count = len(experiences)

            # 构建提示词
            prompt = f"""
基于以下模式、洞察和经验统计数据，生成3-5条高质量改进建议。
这些建议应该具体、可操作，并能显著提高系统的性能和学习能力。

统计数据:
- 经验总数: {total_count}
- 失败率: {failure_count / total_count:.1%} ({failure_count}/{total_count})
- 经验类型: {", ".join(exp_types)}

识别的模式:
{json.dumps(patterns, indent=2, ensure_ascii=False)}

提取的洞察:
{json.dumps(insights, indent=2, ensure_ascii=False)}

返回一个JSON数组，每个建议包含以下字段:
- type: 建议类型（improvement, avoidance, standardization等）
- target_area: 目标领域
- recommendation: 建议描述
- actions: 具体行动步骤（数组）
- priority: 优先级（high, medium, low）
- expected_impact: 预期影响

仅返回JSON格式的建议数组，不要包含其他文本。
            """

            # 调用AI服务
            response = await self.ai_service.generate(prompt)

            # 解析响应
            try:
                result = json.loads(response)
                if isinstance(result, list):
                    return result
                if isinstance(result, dict) and "recommendations" in result:
                    return result["recommendations"]
                return []
            except json.JSONDecodeError:
                logger.warning("AI服务返回的结果不是有效的JSON格式")
                return []

        except Exception as e:
            logger.error(f"AI建议生成失败: {e!s}")
            return []

    async def _calculate_metrics(self, experiences: List[LearningExperience]) -> Dict[str, Any]:
        """
        计算学习性能指标

        Args:
            experiences: 经验列表

        Returns:
            指标字典
        """
        # 初始化指标
        metrics = {
            "total_experiences": len(experiences),
            "success_rate": 0.0,
            "by_type": {},
            "trend": {},
            "confidence_avg": 0.0,
        }

        if not experiences:
            return metrics

        # 计算总体成功率
        success_count = len([exp for exp in experiences if exp.outcome == LearningOutcome.SUCCESS])
        partial_count = len(
            [exp for exp in experiences if exp.outcome == LearningOutcome.PARTIAL_SUCCESS]
        )

        # 部分成功算作0.5个成功
        total_success = success_count + (partial_count * 0.5)
        metrics["success_rate"] = total_success / len(experiences)

        # 按类型计算
        types = set(exp.type.value for exp in experiences)
        for exp_type in types:
            type_exps = [exp for exp in experiences if exp.type.value == exp_type]

            # 计算此类型的成功率
            type_success = len([exp for exp in type_exps if exp.outcome == LearningOutcome.SUCCESS])
            type_partial = len(
                [exp for exp in type_exps if exp.outcome == LearningOutcome.PARTIAL_SUCCESS]
            )
            type_total_success = type_success + (type_partial * 0.5)

            metrics["by_type"][exp_type] = {
                "count": len(type_exps),
                "success_rate": type_total_success / len(type_exps) if type_exps else 0.0,
            }

        # 计算趋势（将经验分为三个时间段）
        if len(experiences) >= 15:
            period_size = len(experiences) // 3

            # 按创建时间排序
            sorted_exps = sorted(experiences, key=lambda exp: exp.created_at)

            # 计算每个时间段的成功率
            for i in range(3):
                start = i * period_size
                end = start + period_size if i < 2 else len(sorted_exps)
                period_exps = sorted_exps[start:end]

                period_success = len(
                    [exp for exp in period_exps if exp.outcome == LearningOutcome.SUCCESS]
                )
                period_partial = len(
                    [exp for exp in period_exps if exp.outcome == LearningOutcome.PARTIAL_SUCCESS]
                )
                period_total_success = period_success + (period_partial * 0.5)

                metrics["trend"][f"period_{i + 1}"] = {
                    "count": len(period_exps),
                    "success_rate": period_total_success / len(period_exps) if period_exps else 0.0,
                }

        # 计算平均置信度
        total_confidence = sum(exp.confidence for exp in experiences)
        metrics["confidence_avg"] = total_confidence / len(experiences)

        return metrics

    async def _update_knowledge_from_reflection(self, reflection: ReflectionResult) -> List[str]:
        """
        将反思结果更新到知识库

        Args:
            reflection: 反思结果

        Returns:
            创建的知识条目ID列表
        """
        if not self.knowledge_manager:
            return []

        knowledge_ids = []

        try:
            # 为每个有价值的洞察创建知识条目
            for insight in reflection.insights:
                # 创建知识条目
                entry = KnowledgeEntry.create(
                    content=insight,
                    category=KnowledgeCategory.INSIGHT,
                    source=KnowledgeSource.REFLECTION,
                    confidence=0.85,  # 反思产生的洞察通常具有较高置信度
                    tags=["reflection", "insight"],
                    metadata={
                        "reflection_id": reflection.id,
                        "created_at": reflection.created_at,
                        "experience_count": reflection.experience_count,
                    },
                )

                # 添加到知识库
                entry_id = await self.knowledge_manager.add_entry(entry)
                knowledge_ids.append(entry_id)

            # 为高优先级建议创建知识条目
            for recommendation in reflection.recommendations:
                if recommendation.get("priority") == "high":
                    # 创建建议内容
                    content = (
                        f"建议：{recommendation.get('recommendation')}\n\n"
                        f"行动步骤：\n"
                        + "\n".join(f"- {action}" for action in recommendation.get("actions", []))
                    )

                    # 创建知识条目
                    entry = KnowledgeEntry.create(
                        content=content,
                        category=KnowledgeCategory.RECOMMENDATION,
                        source=KnowledgeSource.REFLECTION,
                        confidence=0.8,
                        tags=["reflection", "recommendation", recommendation.get("type", "")],
                        metadata={
                            "reflection_id": reflection.id,
                            "target_area": recommendation.get("target_area", ""),
                            "priority": recommendation.get("priority", ""),
                            "created_at": reflection.created_at,
                        },
                    )

                    # 添加到知识库
                    entry_id = await self.knowledge_manager.add_entry(entry)
                    knowledge_ids.append(entry_id)

            logger.info(f"从反思结果创建了{len(knowledge_ids)}个知识条目")
            return knowledge_ids

        except Exception as e:
            logger.error(f"更新知识库失败: {e!s}")
            return knowledge_ids  # 返回任何成功创建的条目ID

    async def get_reflection_results(
        self, limit: int = 10, include_patterns: bool = True, include_recommendations: bool = True
    ) -> List[Dict[str, Any]]:
        """
        获取最近的反思结果

        Args:
            limit: 结果数量限制
            include_patterns: 是否包含模式
            include_recommendations: 是否包含建议

        Returns:
            反思结果列表
        """
        # 按创建时间排序结果
        sorted_results = sorted(
            self.reflection_results.values(),
            key=lambda r: r.created_at,
            reverse=True,  # 最新的在前
        )

        # 限制数量
        results = sorted_results[:limit]

        # 转换为字典格式
        result_dicts = []
        for result in results:
            result_dict = {
                "id": result.id,
                "created_at": result.created_at,
                "experience_count": result.experience_count,
                "insights": result.insights,
                "metrics": result.metrics,
            }

            # 有选择地包含模式和建议
            if include_patterns:
                result_dict["patterns"] = result.patterns

            if include_recommendations:
                result_dict["recommendations"] = result.recommendations

            result_dicts.append(result_dict)

        return result_dicts

    async def get_reflection_by_id(self, reflection_id: str) -> Optional[Dict[str, Any]]:
        """
        通过ID获取特定反思结果

        Args:
            reflection_id: 反思结果ID

        Returns:
            反思结果字典，如果未找到则为None
        """
        if reflection_id not in self.reflection_results:
            return None

        result = self.reflection_results[reflection_id]
        return result.to_dict()

    async def delete_reflection(self, reflection_id: str) -> bool:
        """
        删除反思结果

        Args:
            reflection_id: 反思结果ID

        Returns:
            如果删除成功则为True，否则为False
        """
        if reflection_id not in self.reflection_results:
            return False

        # 删除反思结果
        del self.reflection_results[reflection_id]

        # 保存更改
        await self._save_reflection_results()

        logger.debug(f"删除了反思结果 {reflection_id}")
        return True

    async def get_latest_metrics(self) -> Dict[str, Any]:
        """
        获取最新的性能指标

        Returns:
            最新的指标字典，如果没有则为空字典
        """
        if not self.reflection_results:
            return {}

        # 找到最新的反思结果
        latest = max(self.reflection_results.values(), key=lambda r: r.created_at)

        return latest.metrics

    async def schedule_reflection(self) -> bool:
        """
        调度定期反思过程

        Returns:
            如果执行了反思则为True，否则为False
        """
        # 检查是否应该执行反思
        if not await self.should_reflect():
            return False

        # 执行反思
        result = await self.reflect()

        return result is not None
