"""
内容质量评估器
-----------

评估AI生成内容的质量、完整性和相关性。
"""

import json
import logging
import re
from typing import Any, Dict, List, Optional, Tuple, Union

from .base_evaluator import BaseEvaluator


# 配置日志
logger = logging.getLogger(__name__)


class ContentEvaluator(BaseEvaluator):
    """
    内容质量评估器，用于评估AI生成内容的质量
    """

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        save_results: bool = True,
        results_dir: Optional[str] = None,
    ):
        """
        初始化内容质量评估器

        Args:
            config: 评估器配置
            save_results: 是否保存评估结果
            results_dir: 结果保存目录
        """
        super().__init__(
            name="content_evaluator",
            config=config,
            save_results=save_results,
            results_dir=results_dir,
        )

        # 默认评估配置
        self.default_config = {
            "min_length": 100,  # 最小内容长度
            "comprehensiveness_weight": 0.3,  # 全面性权重
            "structure_weight": 0.2,  # 结构权重
            "relevance_weight": 0.3,  # 相关性权重
            "actionability_weight": 0.2,  # 可操作性权重
            "required_sections": [],  # 必需的章节
            "expected_topics": [],  # 期望包含的主题
            "expected_recommendations": False,  # 是否需要包含建议
        }

        # 合并配置
        for key, value in self.default_config.items():
            if key not in self.config:
                self.config[key] = value

    def evaluate(self, ai_output: str, **kwargs: Any) -> Dict[str, Any]:
        """
        评估AI输出内容的质量

        Args:
            ai_output: AI生成的输出文本
            **kwargs: 额外评估参数，可包括：
                - expected_topics: 期望包含的主题列表
                - required_sections: 必需的章节列表
                - context: 相关的上下文信息
                - query: 原始查询内容

        Returns:
            评估结果字典
        """
        # 更新配置（如果提供）
        if "expected_topics" in kwargs:
            self.config["expected_topics"] = kwargs["expected_topics"]

        if "required_sections" in kwargs:
            self.config["required_sections"] = kwargs["required_sections"]

        # 初始化结果
        result = {"passed": False, "score": 0.0, "details": {}, "issues": [], "suggestions": []}

        # 1. 长度检查
        length = len(ai_output)
        min_length = self.config["min_length"]

        result["details"]["length"] = {
            "value": length,
            "min_required": min_length,
            "passed": length >= min_length,
        }

        if length < min_length:
            result["issues"].append(f"内容长度不足（{length} < {min_length}字符）")
            result["suggestions"].append("增加内容详细度和深度")

        # 2. 评估全面性
        comprehensiveness_score = self._evaluate_comprehensiveness(ai_output, **kwargs)
        result["details"]["comprehensiveness"] = comprehensiveness_score

        # 3. 评估结构
        structure_score = self._evaluate_structure(ai_output, **kwargs)
        result["details"]["structure"] = structure_score

        # 4. 评估相关性
        relevance_score = self._evaluate_relevance(ai_output, **kwargs)
        result["details"]["relevance"] = relevance_score

        # 5. 评估可操作性
        actionability_score = self._evaluate_actionability(ai_output, **kwargs)
        result["details"]["actionability"] = actionability_score

        # 计算总分
        total_score = (
            comprehensiveness_score["score"] * self.config["comprehensiveness_weight"]
            + structure_score["score"] * self.config["structure_weight"]
            + relevance_score["score"] * self.config["relevance_weight"]
            + actionability_score["score"] * self.config["actionability_weight"]
        )

        # 最终结果
        result["score"] = total_score
        result["passed"] = total_score >= 0.7  # 70%为通过线

        # 更新统计
        self.update_stats(result)

        # 保存结果
        self.save_evaluation_result(result)

        return result

    def _evaluate_comprehensiveness(self, content: str, **kwargs: Any) -> Dict[str, Any]:
        """
        评估内容的全面性

        Args:
            content: AI生成的内容
            **kwargs: 额外参数

        Returns:
            全面性评分详情
        """
        result = {"score": 0.0, "details": {}, "issues": []}

        # 检查必需章节的覆盖率
        required_sections = kwargs.get("required_sections", self.config["required_sections"])

        if required_sections:
            # 尝试检测章节标题
            section_pattern = r"#+\s+(.*?)(?=\n|$)"
            detected_sections = re.findall(section_pattern, content)
            detected_sections = [s.strip().lower() for s in detected_sections]

            # 计算匹配的章节
            matched_sections = []
            missing_sections = []

            for required in required_sections:
                found = False
                for detected in detected_sections:
                    # 简单的部分匹配检查
                    if required.lower() in detected:
                        matched_sections.append(required)
                        found = True
                        break

                if not found:
                    missing_sections.append(required)

            # 章节覆盖分数
            if required_sections:
                section_coverage = len(matched_sections) / len(required_sections)
            else:
                section_coverage = 1.0

            result["details"]["section_coverage"] = {
                "matched": matched_sections,
                "missing": missing_sections,
                "score": section_coverage,
            }

            if missing_sections:
                result["issues"].append(f"缺少必需章节: {', '.join(missing_sections)}")
        else:
            # 没有指定必需章节，默认全面
            result["details"]["section_coverage"] = {"matched": [], "missing": [], "score": 1.0}

        # 检查主题覆盖率
        expected_topics = kwargs.get("expected_topics", self.config["expected_topics"])

        if expected_topics:
            matched_topics = []
            missing_topics = []

            for topic in expected_topics:
                if topic.lower() in content.lower():
                    matched_topics.append(topic)
                else:
                    missing_topics.append(topic)

            # 主题覆盖分数
            if expected_topics:
                topic_coverage = len(matched_topics) / len(expected_topics)
            else:
                topic_coverage = 1.0

            result["details"]["topic_coverage"] = {
                "matched": matched_topics,
                "missing": missing_topics,
                "score": topic_coverage,
            }

            if missing_topics:
                result["issues"].append(f"未涵盖期望主题: {', '.join(missing_topics)}")
        else:
            # 没有指定主题，默认全面
            result["details"]["topic_coverage"] = {"matched": [], "missing": [], "score": 1.0}

        # 深度评估（使用字数和段落数作为简单指标）
        paragraphs = content.split("\n\n")
        paragraph_count = len(paragraphs)

        depth_score = min(1.0, paragraph_count / 8)  # 假设8个段落为理想深度

        result["details"]["depth"] = {"paragraph_count": paragraph_count, "score": depth_score}

        if paragraph_count < 3:
            result["issues"].append("内容深度不足，段落数量过少")

        # 计算总分
        section_weight = 0.4
        topic_weight = 0.4
        depth_weight = 0.2

        section_score = result["details"]["section_coverage"]["score"]
        topic_score = result["details"]["topic_coverage"]["score"]

        total_score = (
            section_score * section_weight + topic_score * topic_weight + depth_score * depth_weight
        )

        result["score"] = total_score

        return result

    def _evaluate_structure(self, content: str, **kwargs: Any) -> Dict[str, Any]:
        """
        评估内容的结构

        Args:
            content: AI生成的内容
            **kwargs: 额外参数

        Returns:
            结构评分详情
        """
        result = {"score": 0.0, "details": {}, "issues": []}

        # 检查标题的存在和层次
        headings = re.findall(r"(#+)\s+(.*?)(?=\n|$)", content)

        heading_counts = {}
        for level, _ in headings:
            level_num = len(level)
            heading_counts[level_num] = heading_counts.get(level_num, 0) + 1

        # 统计各级标题数量
        result["details"]["heading_counts"] = heading_counts

        # 检查标题层次的逻辑性
        heading_levels = [len(level) for level, _ in headings]

        # 检查是否有标题
        has_headings = len(heading_levels) > 0

        # 检查层级跳跃
        has_level_jumps = False
        for i in range(1, len(heading_levels)):
            if heading_levels[i] > heading_levels[i - 1] + 1:
                has_level_jumps = True
                result["issues"].append(
                    f"标题层级出现跳跃: {heading_levels[i - 1]} 到 {heading_levels[i]}"
                )

        # 段落结构
        paragraphs = [p for p in content.split("\n\n") if p.strip()]
        avg_paragraph_length = sum(len(p) for p in paragraphs) / max(1, len(paragraphs))

        # 段落长度过长或过短都不理想
        paragraph_length_score = 1.0
        if avg_paragraph_length > 500:
            paragraph_length_score = 0.7
            result["issues"].append(f"段落平均长度过长 ({avg_paragraph_length:.0f} 字符)")
        elif avg_paragraph_length < 50:
            paragraph_length_score = 0.7
            result["issues"].append(f"段落平均长度过短 ({avg_paragraph_length:.0f} 字符)")

        # 代码块和列表的使用
        code_blocks = re.findall(r"```.*?```", content, re.DOTALL)
        bullet_lists = re.findall(r"(^|\n)[ \t]*[-*][ \t]+", content)
        numbered_lists = re.findall(r"(^|\n)[ \t]*\d+\.[ \t]+", content)

        # 格式多样性
        has_code = len(code_blocks) > 0
        has_lists = len(bullet_lists) + len(numbered_lists) > 0

        format_diversity_score = 0.5

        if has_code and has_lists:
            format_diversity_score = 1.0
        elif has_code or has_lists:
            format_diversity_score = 0.8
        else:
            result["issues"].append("内容格式缺乏多样性，考虑添加代码块或列表")

        # 评分详情
        result["details"]["has_headings"] = has_headings
        result["details"]["has_level_jumps"] = has_level_jumps
        result["details"]["avg_paragraph_length"] = avg_paragraph_length
        result["details"]["has_code_blocks"] = has_code
        result["details"]["has_lists"] = has_lists

        # 计算总分
        heading_weight = 0.3
        paragraph_weight = 0.3
        format_weight = 0.4

        heading_score = 1.0 if has_headings and not has_level_jumps else 0.5

        total_score = (
            heading_score * heading_weight
            + paragraph_length_score * paragraph_weight
            + format_diversity_score * format_weight
        )

        result["score"] = total_score

        return result

    def _evaluate_relevance(self, content: str, **kwargs: Any) -> Dict[str, Any]:
        """
        评估内容的相关性

        Args:
            content: AI生成的内容
            **kwargs: 额外参数，包括context和query

        Returns:
            相关性评分详情
        """
        result = {"score": 0.0, "details": {}, "issues": []}

        query = kwargs.get("query", "")
        context = kwargs.get("context", "")

        # 简单的关键词匹配评估
        if query:
            # 提取查询关键词
            query_words = set(re.findall(r"\b\w+\b", query.lower()))
            query_words = {w for w in query_words if len(w) > 3}  # 过滤短词

            # 检查内容中包含的查询关键词
            content_lower = content.lower()
            matched_keywords = []

            for word in query_words:
                if word in content_lower:
                    matched_keywords.append(word)

            # 关键词匹配率
            if query_words:
                keyword_match_rate = len(matched_keywords) / len(query_words)
            else:
                keyword_match_rate = 1.0

            result["details"]["keyword_match"] = {
                "total_keywords": len(query_words),
                "matched_keywords": matched_keywords,
                "match_rate": keyword_match_rate,
            }

            if keyword_match_rate < 0.7:
                result["issues"].append("与查询关键词的匹配度不足")
        else:
            # 没有查询，默认相关
            result["details"]["keyword_match"] = {
                "total_keywords": 0,
                "matched_keywords": [],
                "match_rate": 1.0,
            }

        # 内容聚焦度评估
        # 简单使用查询关键词出现的频率和分布
        focus_score = 1.0

        if query and query_words:
            # 检查每个段落中的关键词出现情况
            paragraphs = content.split("\n\n")
            paragraphs_with_keywords = 0

            for para in paragraphs:
                has_keyword = any(word in para.lower() for word in query_words)
                if has_keyword:
                    paragraphs_with_keywords += 1

            # 计算段落覆盖率
            para_coverage = paragraphs_with_keywords / len(paragraphs) if paragraphs else 0

            # 理想的覆盖率应在60-90%之间
            if para_coverage < 0.6:
                focus_score = 0.6
                result["issues"].append("内容与查询主题的聚焦度不足")
            elif para_coverage > 0.9:
                focus_score = 0.9  # 过于集中也不理想

        result["details"]["focus_score"] = focus_score

        # 计算总分
        keyword_weight = 0.6
        focus_weight = 0.4

        keyword_score = result["details"]["keyword_match"]["match_rate"]

        total_score = keyword_score * keyword_weight + focus_score * focus_weight

        result["score"] = total_score

        return result

    def _evaluate_actionability(self, content: str, **kwargs: Any) -> Dict[str, Any]:
        """
        评估内容的可操作性

        Args:
            content: AI生成的内容
            **kwargs: 额外参数

        Returns:
            可操作性评分详情
        """
        result = {"score": 0.0, "details": {}, "issues": []}

        # 检查是否需要包含建议
        need_recommendations = kwargs.get(
            "expected_recommendations", self.config["expected_recommendations"]
        )

        # 如果不需要建议，直接给高分并返回
        if not need_recommendations:
            result["score"] = 1.0
            result["details"]["has_recommendations"] = "not_required"
            return result

        # 检测建议或推荐段落
        recommendation_terms = [
            "建议",
            "推荐",
            "改进",
            "解决",
            "修复",
            "策略",
            "方法",
            "recommend",
            "suggest",
            "improve",
            "solve",
            "fix",
            "strategy",
            "method",
            "approach",
        ]

        # 检查这些术语出现在标题中的段落
        has_recommendation_heading = False
        recommendation_content = ""

        headings = re.findall(r"#+\s+(.*?)(?=\n|$)", content)
        for heading in headings:
            heading_lower = heading.lower()
            if any(term in heading_lower for term in recommendation_terms):
                has_recommendation_heading = True
                # 尝试提取该标题下的内容
                heading_pattern = re.escape(heading)
                match = re.search(
                    rf"#+\s+{heading_pattern}\s*\n(.*?)(?=\n#+\s+|$)", content, re.DOTALL
                )
                if match:
                    recommendation_content = match.group(1).strip()
                break

        # 如果没有专门的标题，搜索带有这些术语的段落
        if not has_recommendation_heading:
            # 分割成段落并搜索
            paragraphs = content.split("\n\n")
            for para in paragraphs:
                para_lower = para.lower()
                if any(term in para_lower for term in recommendation_terms):
                    recommendation_content = para
                    break

        # 评估建议的具体性
        specificity_score = 0.0
        if recommendation_content:
            # 检查具体的数字、代码片段或列表
            has_numbers = bool(re.search(r"\d+", recommendation_content))
            has_code = "```" in recommendation_content
            has_lists = bool(
                re.search(r"(^|\n)[ \t]*[-*][ \t]+|\d+\.[ \t]+", recommendation_content)
            )

            # 计算具体性得分
            if has_code:
                specificity_score = 1.0  # 代码示例是非常具体的
            elif has_lists and has_numbers:
                specificity_score = 0.9  # 带数字的列表很好
            elif has_lists:
                specificity_score = 0.8  # 列表形式的建议也不错
            elif has_numbers:
                specificity_score = 0.7  # 含有数字的建议还行
            elif len(recommendation_content) > 150:
                specificity_score = 0.6  # 长度足够的内容
            else:
                specificity_score = 0.4  # 有建议但不够具体

        # 汇总建议的评估结果
        result["details"]["has_recommendation_heading"] = has_recommendation_heading
        result["details"]["has_recommendation_content"] = bool(recommendation_content)
        result["details"]["recommendation_specificity"] = specificity_score

        if not recommendation_content:
            result["score"] = 0.0
            result["issues"].append("没有找到建议或推荐性内容")
        else:
            # 开头有专门标题更好
            heading_score = 1.0 if has_recommendation_heading else 0.7

            # 计算最终分数
            result["score"] = (heading_score * 0.3) + (specificity_score * 0.7)

            if not has_recommendation_heading:
                result["issues"].append("建议没有独立标题部分")

            if specificity_score < 0.6:
                result["issues"].append("建议不够具体，需要提供更详细的操作步骤")

        return result
