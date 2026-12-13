"""
学习反馈循环
-----------

实现AI分析系统的反馈循环机制，用于动态调整分析策略并持续改进模型。
"""

import json
import logging
import os
import random
import time
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# 导入相关组件
from .samples.sample_manager import SampleManager


# 配置日志
logger = logging.getLogger(__name__)


class FeedbackSource(Enum):
    """反馈来源"""

    USER = "user"  # 用户提供的直接反馈
    SYSTEM = "system"  # 系统自动生成的反馈
    COMPARISON = "comparison"  # 通过比较不同模型结果生成的反馈
    PERFORMANCE = "performance"  # 基于性能指标的反馈


class FeedbackSentiment(Enum):
    """反馈情感"""

    POSITIVE = "positive"  # 积极反馈（高质量分析）
    NEUTRAL = "neutral"  # 中性反馈
    NEGATIVE = "negative"  # 消极反馈（低质量分析）


class LearningFeedbackLoop:
    """
    学习反馈循环，实现AI分析系统的自我改进机制
    """

    def __init__(
        self,
        feedback_dir: str = None,
        enable_active_learning: bool = True,
        threshold_to_trigger_learning: int = 5,
        learning_rate: float = 0.1,
        quality_threshold: float = 0.7,
    ):
        """
        初始化学习反馈循环

        Args:
            feedback_dir: 反馈存储目录
            enable_active_learning: 是否启用主动学习
            threshold_to_trigger_learning: 触发学习的反馈阈值
            learning_rate: 学习率（0.0-1.0）
            quality_threshold: 质量阈值
        """
        # 设置反馈目录
        self.feedback_dir = feedback_dir or os.path.join(os.getenv("DATA_DIR", "data"), "feedback")

        # 确保目录存在
        os.makedirs(self.feedback_dir, exist_ok=True)

        # 创建样本管理器
        self.sample_manager = SampleManager()

        # 配置
        self.enable_active_learning = enable_active_learning
        self.threshold_to_trigger_learning = threshold_to_trigger_learning
        self.learning_rate = learning_rate
        self.quality_threshold = quality_threshold

        # 状态跟踪
        self.pending_feedback_count = 0
        self.last_learning_time = time.time()
        self.total_feedback_count = 0
        self.positive_feedback_count = 0
        self.negative_feedback_count = 0

        # 加载现有反馈统计
        self._load_feedback_stats()

        logger.info(
            f"学习反馈循环初始化完成，主动学习：{'启用' if enable_active_learning else '禁用'}"
        )

    def add_feedback(
        self,
        analysis_id: str,
        feedback: Dict[str, Any],
        source: FeedbackSource = FeedbackSource.USER,
        feedback_type: FeedbackSentiment = None,
    ) -> bool:
        """
        添加反馈

        Args:
            analysis_id: 分析ID
            feedback: 反馈内容
            source: 反馈来源
            feedback_type: 反馈类型

        Returns:
            是否成功添加
        """
        try:
            # 确定反馈类型
            if feedback_type is None:
                # 根据评分或内容推断反馈类型
                if "score" in feedback:
                    score = feedback["score"]
                    if score >= self.quality_threshold:
                        feedback_type = FeedbackSentiment.POSITIVE
                    elif score <= 1 - self.quality_threshold:
                        feedback_type = FeedbackSentiment.NEGATIVE
                    else:
                        feedback_type = FeedbackSentiment.NEUTRAL
                else:
                    # 默认为中性
                    feedback_type = FeedbackSentiment.NEUTRAL

            # 构建反馈记录
            feedback_record = {
                "id": f"feedback_{int(time.time())}_{random.randint(1000, 9999)}",
                "analysis_id": analysis_id,
                "timestamp": datetime.now().isoformat(),
                "source": source.value,
                "type": feedback_type.value,
                "feedback": feedback,
                "processed": False,
            }

            # 保存反馈
            feedback_file = os.path.join(self.feedback_dir, f"{feedback_record['id']}.json")

            with open(feedback_file, "w", encoding="utf-8") as f:
                json.dump(feedback_record, f, indent=2, ensure_ascii=False)

            # 更新统计信息
            self.total_feedback_count += 1
            self.pending_feedback_count += 1

            if feedback_type == FeedbackSentiment.POSITIVE:
                self.positive_feedback_count += 1
            elif feedback_type == FeedbackSentiment.NEGATIVE:
                self.negative_feedback_count += 1

            # 检查是否需要触发学习
            self._check_trigger_learning()

            return True

        except Exception as e:
            logger.error(f"添加反馈失败: {e}")
            return False

    def compare_analyses(
        self,
        gdb_output: str,
        context: Dict[str, Any],
        claude_result: Dict[str, Any] = None,
        ollama_result: Dict[str, Any] = None,
    ) -> Dict[str, Any]:
        """
        比较不同模型的分析结果

        Args:
            gdb_output: GDB调试输出
            context: 分析上下文
            claude_result: Claude分析结果
            ollama_result: Ollama分析结果

        Returns:
            比较结果和评分
        """
        # 验证输入
        if claude_result is None and ollama_result is None:
            return {"error": "需要至少一个分析结果", "success": False}

        # 比较结果
        comparison = {"timestamp": datetime.now().isoformat(), "scores": {}, "notes": []}

        # 提取分析结果
        claude_analysis = claude_result.get("result", {}) if claude_result else {}
        ollama_analysis = ollama_result.get("result", {}) if ollama_result else {}

        # 记录处理时间（如果有）
        if claude_result and "analysis_time_seconds" in claude_result:
            comparison["claude_time"] = claude_result["analysis_time_seconds"]

        if ollama_result and "analysis_time_seconds" in ollama_result:
            comparison["ollama_time"] = ollama_result["analysis_time_seconds"]

        # 计算时间比率（如果有）
        if "claude_time" in comparison and "ollama_time" in comparison:
            comparison["scores"]["time_ratio"] = (
                comparison["claude_time"] / comparison["ollama_time"]
            )

        # 如果只有一个结果，则直接返回
        if claude_result is None:
            comparison["scores"]["ollama"] = self._calculate_score(ollama_analysis)
            comparison["notes"].append("只有Ollama分析结果")
            return comparison

        if ollama_result is None:
            comparison["scores"]["claude"] = self._calculate_score(claude_analysis)
            comparison["notes"].append("只有Claude分析结果")
            return comparison

        # 比较两个分析结果

        # 1. 比较问题识别
        claude_issues = self._extract_issues(claude_analysis)
        ollama_issues = self._extract_issues(ollama_analysis)

        issue_overlap = self._calculate_overlap(claude_issues, ollama_issues)
        comparison["issue_overlap"] = issue_overlap

        # 2. 比较根本原因分析
        claude_root_cause = claude_analysis.get("root_cause", "")
        ollama_root_cause = ollama_analysis.get("root_cause", "")

        root_cause_similarity = self._calculate_text_similarity(
            claude_root_cause, ollama_root_cause
        )
        comparison["root_cause_similarity"] = root_cause_similarity

        # 3. 比较修复建议
        claude_remediation = claude_analysis.get("remediation", [])
        ollama_remediation = ollama_analysis.get("remediation", [])

        if isinstance(claude_remediation, str):
            claude_remediation = [claude_remediation]

        if isinstance(ollama_remediation, str):
            ollama_remediation = [ollama_remediation]

        remediation_overlap = self._calculate_overlap(claude_remediation, ollama_remediation)
        comparison["remediation_overlap"] = remediation_overlap

        # 计算总体得分
        # 假设Claude分析是"黄金标准"
        ollama_score = issue_overlap * 0.4 + root_cause_similarity * 0.4 + remediation_overlap * 0.2

        comparison["scores"]["claude"] = 1.0  # Claude作为标准
        comparison["scores"]["ollama"] = min(1.0, max(0.0, ollama_score))

        # 根据得分确定是否需要添加到学习样本
        if comparison["scores"]["ollama"] < self.quality_threshold:
            # Ollama得分低，添加到学习样本
            if self.enable_active_learning:
                self._add_learning_sample(gdb_output, context, claude_analysis)
                comparison["notes"].append("已添加到学习样本")

        return comparison

    def process_feedback_batch(self, max_count: int = 20) -> Dict[str, Any]:
        """
        处理一批反馈

        Args:
            max_count: 最大处理数量

        Returns:
            处理结果统计
        """
        # 查找未处理的反馈
        unprocessed = self._find_unprocessed_feedback(max_count)

        if not unprocessed:
            return {"processed": 0, "skipped": 0, "added_to_learning": 0}

        # 处理结果统计
        result = {"processed": 0, "skipped": 0, "added_to_learning": 0}

        # 处理每个反馈
        for feedback_file in unprocessed:
            try:
                # 读取反馈
                with open(feedback_file, encoding="utf-8") as f:
                    feedback_record = json.load(f)

                # 提取信息
                feedback_type = feedback_record.get("type")
                feedback_content = feedback_record.get("feedback", {})

                # 根据反馈类型处理
                if feedback_type == FeedbackSentiment.NEGATIVE.value:
                    # 负面反馈，可能需要添加到学习样本
                    if self.enable_active_learning and "correct_analysis" in feedback_content:
                        # 从反馈中获取正确分析
                        correct_analysis = feedback_content["correct_analysis"]
                        gdb_output = feedback_content.get("gdb_output", "")
                        context = feedback_content.get("context", {})

                        # 添加到学习样本
                        if gdb_output and correct_analysis:
                            self._add_learning_sample(gdb_output, context, correct_analysis)
                            result["added_to_learning"] += 1

                # 标记为已处理
                feedback_record["processed"] = True

                # 保存更新
                with open(feedback_file, "w", encoding="utf-8") as f:
                    json.dump(feedback_record, f, indent=2, ensure_ascii=False)

                result["processed"] += 1

            except Exception as e:
                logger.error(f"处理反馈失败: {feedback_file}, 错误: {e}")
                result["skipped"] += 1

        # 更新统计信息
        self.pending_feedback_count -= result["processed"]
        self._save_feedback_stats()

        return result

    def trigger_learning_cycle(self) -> Dict[str, Any]:
        """
        触发学习周期，处理所有待处理的反馈并进行学习

        Returns:
            学习结果
        """
        logger.info("触发学习周期")

        # 处理所有待处理反馈
        processing_result = self.process_feedback_batch(max_count=100)

        # 如果有添加到学习的样本，则训练模型
        if processing_result["added_to_learning"] > 0:
            # 创建训练批次
            training_path = self.sample_manager.export_for_fine_tuning(
                output_dir=os.path.join(self.feedback_dir, "training_batches"),
                sample_count=max(10, processing_result["added_to_learning"] * 2),
            )

            # 更新最后学习时间
            self.last_learning_time = time.time()

            # 返回结果
            return {
                "success": True,
                "processing_result": processing_result,
                "training_path": training_path,
                "timestamp": datetime.now().isoformat(),
            }

        # 没有学习样本，但处理了反馈
        if processing_result["processed"] > 0:
            return {
                "success": True,
                "processing_result": processing_result,
                "note": "处理了反馈，但没有添加学习样本",
                "timestamp": datetime.now().isoformat(),
            }

        # 没有处理任何反馈
        return {
            "success": False,
            "note": "没有待处理的反馈",
            "timestamp": datetime.now().isoformat(),
        }

    def get_learning_stats(self) -> Dict[str, Any]:
        """
        获取学习统计信息

        Returns:
            学习统计信息
        """
        # 样本统计
        sample_counts = {
            category: len(self.sample_manager.list_samples(category))
            for category in self.sample_manager.categories.keys()
        }

        # 反馈统计
        feedback_stats = {
            "total": self.total_feedback_count,
            "positive": self.positive_feedback_count,
            "negative": self.negative_feedback_count,
            "neutral": self.total_feedback_count
            - self.positive_feedback_count
            - self.negative_feedback_count,
            "pending": self.pending_feedback_count,
        }

        # 学习统计
        learning_stats = {
            "last_learning_time": self.last_learning_time,
            "time_since_last_learning": time.time() - self.last_learning_time,
            "active_learning": self.enable_active_learning,
            "learning_rate": self.learning_rate,
            "quality_threshold": self.quality_threshold,
        }

        return {
            "samples": sample_counts,
            "feedback": feedback_stats,
            "learning": learning_stats,
            "timestamp": datetime.now().isoformat(),
        }

    def _check_trigger_learning(self) -> None:
        """
        检查是否需要触发学习
        """
        # 检查是否启用主动学习
        if not self.enable_active_learning:
            return

        # 检查是否达到阈值
        if self.pending_feedback_count >= self.threshold_to_trigger_learning:
            logger.info(
                f"达到触发学习阈值 ({self.pending_feedback_count} >= {self.threshold_to_trigger_learning})"
            )
            self.trigger_learning_cycle()

    def _add_learning_sample(
        self,
        gdb_output: str,
        context: Dict[str, Any],
        analysis: Dict[str, Any],
        category: str = "general",
    ) -> str:
        """
        添加学习样本

        Args:
            gdb_output: GDB调试输出
            context: 分析上下文
            analysis: 分析结果
            category: 样本类别

        Returns:
            样本ID
        """
        # 确定类别
        if "issue_type" in analysis:
            issue_type = analysis["issue_type"].lower()
            if issue_type in self.sample_manager.categories:
                category = issue_type

        # 添加元数据
        metadata = {
            "source": "feedback_loop",
            "added_at": datetime.now().isoformat(),
            "context": context,
        }

        # 添加样本
        return self.sample_manager.add_sample(
            gdb_output=gdb_output, analysis=analysis, category=category, metadata=metadata
        )

    def _find_unprocessed_feedback(self, max_count: int) -> List[str]:
        """
        查找未处理的反馈

        Args:
            max_count: 最大数量

        Returns:
            未处理反馈文件路径列表
        """
        unprocessed = []

        # 遍历反馈目录
        for file_name in os.listdir(self.feedback_dir):
            if not file_name.endswith(".json"):
                continue

            file_path = os.path.join(self.feedback_dir, file_name)

            try:
                # 读取反馈
                with open(file_path, encoding="utf-8") as f:
                    feedback_record = json.load(f)

                # 检查是否已处理
                if not feedback_record.get("processed", False):
                    unprocessed.append(file_path)

                    # 检查是否达到最大数量
                    if len(unprocessed) >= max_count:
                        break

            except Exception as e:
                logger.error(f"读取反馈文件失败: {file_path}, 错误: {e}")

        return unprocessed

    def _load_feedback_stats(self) -> None:
        """
        加载反馈统计信息
        """
        stats_file = os.path.join(self.feedback_dir, "feedback_stats.json")

        if os.path.exists(stats_file):
            try:
                with open(stats_file, encoding="utf-8") as f:
                    stats = json.load(f)

                self.total_feedback_count = stats.get("total", 0)
                self.positive_feedback_count = stats.get("positive", 0)
                self.negative_feedback_count = stats.get("negative", 0)
                self.pending_feedback_count = stats.get("pending", 0)
                self.last_learning_time = stats.get("last_learning_time", time.time())

                logger.info(
                    f"已加载反馈统计信息: 总数={self.total_feedback_count}, 待处理={self.pending_feedback_count}"
                )

            except Exception as e:
                logger.error(f"加载反馈统计信息失败: {e}")
        else:
            # 计算当前统计
            self._calculate_current_stats()

    def _save_feedback_stats(self) -> None:
        """
        保存反馈统计信息
        """
        stats_file = os.path.join(self.feedback_dir, "feedback_stats.json")

        try:
            stats = {
                "total": self.total_feedback_count,
                "positive": self.positive_feedback_count,
                "negative": self.negative_feedback_count,
                "pending": self.pending_feedback_count,
                "last_learning_time": self.last_learning_time,
                "last_updated": datetime.now().isoformat(),
            }

            with open(stats_file, "w", encoding="utf-8") as f:
                json.dump(stats, f, indent=2, ensure_ascii=False)

            logger.debug("反馈统计信息已保存")

        except Exception as e:
            logger.error(f"保存反馈统计信息失败: {e}")

    def _calculate_current_stats(self) -> None:
        """
        计算当前统计信息
        """
        # 重置计数器
        self.total_feedback_count = 0
        self.positive_feedback_count = 0
        self.negative_feedback_count = 0
        self.pending_feedback_count = 0

        # 遍历反馈目录
        for file_name in os.listdir(self.feedback_dir):
            if not file_name.endswith(".json") or file_name == "feedback_stats.json":
                continue

            file_path = os.path.join(self.feedback_dir, file_name)

            try:
                # 读取反馈
                with open(file_path, encoding="utf-8") as f:
                    feedback_record = json.load(f)

                # 更新计数
                self.total_feedback_count += 1

                # 检查是否已处理
                if not feedback_record.get("processed", False):
                    self.pending_feedback_count += 1

                # 检查反馈类型
                feedback_type = feedback_record.get("type")
                if feedback_type == FeedbackSentiment.POSITIVE.value:
                    self.positive_feedback_count += 1
                elif feedback_type == FeedbackSentiment.NEGATIVE.value:
                    self.negative_feedback_count += 1

            except Exception as e:
                logger.error(f"读取反馈文件失败: {file_path}, 错误: {e}")

        logger.info(
            f"计算当前统计信息: 总数={self.total_feedback_count}, 待处理={self.pending_feedback_count}"
        )

    def _extract_issues(self, analysis: Dict[str, Any]) -> List[str]:
        """
        从分析结果中提取问题列表

        Args:
            analysis: 分析结果

        Returns:
            问题列表
        """
        issues = []

        # 直接的问题字段
        if "issue_type" in analysis:
            issues.append(analysis["issue_type"])

        # 问题列表
        if "issues" in analysis and isinstance(analysis["issues"], list):
            for issue in analysis["issues"]:
                if isinstance(issue, str):
                    issues.append(issue)
                elif isinstance(issue, dict) and "description" in issue:
                    issues.append(issue["description"])

        # 漏洞列表
        if "vulnerabilities" in analysis and isinstance(analysis["vulnerabilities"], list):
            for vuln in analysis["vulnerabilities"]:
                if isinstance(vuln, str):
                    issues.append(vuln)
                elif isinstance(vuln, dict) and "description" in vuln:
                    issues.append(vuln["description"])

        return issues

    def _calculate_overlap(self, list1: List[str], list2: List[str]) -> float:
        """
        计算两个列表的重叠度

        Args:
            list1: 列表1
            list2: 列表2

        Returns:
            重叠度（0.0-1.0）
        """
        if not list1 or not list2:
            return 0.0

        # 标准化文本
        normalized1 = [self._normalize_text(item) for item in list1]
        normalized2 = [self._normalize_text(item) for item in list2]

        # 计算匹配数
        match_count = 0

        for item1 in normalized1:
            for item2 in normalized2:
                similarity = self._calculate_text_similarity(item1, item2)
                if similarity >= 0.7:  # 相似度阈值
                    match_count += 1
                    break

        # 计算重叠度
        overlap = match_count / max(len(list1), len(list2))
        return min(1.0, overlap)

    def _calculate_text_similarity(self, text1: str, text2: str) -> float:
        """
        计算两段文本的相似度

        Args:
            text1: 文本1
            text2: 文本2

        Returns:
            相似度（0.0-1.0）
        """
        if not text1 or not text2:
            return 0.0

        # 标准化文本
        text1 = self._normalize_text(text1)
        text2 = self._normalize_text(text2)

        # 简单的词集合相似度计算
        words1 = set(text1.split())
        words2 = set(text2.split())

        # 交集和并集
        intersection = words1.intersection(words2)
        union = words1.union(words2)

        # Jaccard相似度
        if not union:
            return 0.0

        return len(intersection) / len(union)

    def _normalize_text(self, text: str) -> str:
        """
        标准化文本

        Args:
            text: 原始文本

        Returns:
            标准化后的文本
        """
        if not text:
            return ""

        # 转小写
        text = text.lower()

        # 移除标点
        for char in ",.;:!?()[]{}\"'":
            text = text.replace(char, " ")

        # 替换多个空格为单个空格
        text = " ".join(text.split())

        return text

    def _calculate_score(self, analysis: Dict[str, Any]) -> float:
        """
        计算分析结果的质量分数

        Args:
            analysis: 分析结果

        Returns:
            质量分数（0.0-1.0）
        """
        score = 0.5  # 默认中等分数

        # 检查是否有关键字段
        has_key_fields = 0
        key_fields = ["issue_type", "description", "root_cause", "remediation"]

        for field in key_fields:
            if field in analysis and analysis[field]:
                has_key_fields += 1

        # 根据关键字段存在情况调整分数
        field_score = has_key_fields / len(key_fields)

        # 检查详细程度
        detail_score = 0.0

        # 根据描述长度
        if "description" in analysis and isinstance(analysis["description"], str):
            desc_length = len(analysis["description"].split())
            if desc_length > 50:
                detail_score += 0.3
            elif desc_length > 20:
                detail_score += 0.2
            elif desc_length > 10:
                detail_score += 0.1

        # 根据修复建议数量
        if "remediation" in analysis:
            if isinstance(analysis["remediation"], list):
                rem_count = len(analysis["remediation"])
                if rem_count >= 3:
                    detail_score += 0.2
                elif rem_count >= 1:
                    detail_score += 0.1
            elif isinstance(analysis["remediation"], str) and analysis["remediation"]:
                detail_score += 0.1

        # 组合分数
        final_score = 0.6 * field_score + 0.4 * detail_score

        return min(1.0, final_score)
