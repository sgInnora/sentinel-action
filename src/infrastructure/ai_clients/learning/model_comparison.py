"""
模型比较工具
----------

提供Claude与Ollama模型分析结果的详细比较功能。
"""

import difflib
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class ComparisonMetrics:
    """模型比较指标"""

    # 基本指标
    content_similarity: float = 0.0  # 内容相似度 (0-1)
    structure_similarity: float = 0.0  # 结构相似度 (0-1)
    time_efficiency: float = 0.0  # 时间效率比率 (基于Claude时间/Ollama时间)

    # 功能指标
    issue_detection_score: float = 0.0  # 问题检测评分 (0-1)
    vulnerability_detection_score: float = 0.0  # 漏洞检测评分 (0-1)
    recommendation_quality: float = 0.0  # 建议质量评分 (0-1)

    # 总体评分
    claude_score: float = 0.0  # Claude总体评分 (0-1)
    ollama_score: float = 0.0  # Ollama总体评分 (0-1)
    ollama_efficiency: float = 0.0  # Ollama效率评分 (考虑质量和速度)


class ModelComparator:
    """模型比较工具，提供Claude与Ollama分析结果的详细比较"""

    def __init__(
        self,
        output_dir: Optional[str] = None,
        save_reports: bool = True,
        emphasis_weights: Optional[Dict[str, float]] = None,
    ):
        """
        初始化模型比较工具

        Args:
            output_dir: 比较报告输出目录
            save_reports: 是否保存比较报告
            emphasis_weights: 不同指标的权重设置
        """
        self.output_dir = output_dir
        if self.output_dir:
            os.makedirs(self.output_dir, exist_ok=True)

        self.save_reports = save_reports

        # 设置默认权重
        self.default_weights = {
            "content_similarity": 0.15,
            "structure_similarity": 0.05,
            "time_efficiency": 0.20,
            "issue_detection_score": 0.20,
            "vulnerability_detection_score": 0.25,
            "recommendation_quality": 0.15,
        }

        # 应用自定义权重
        self.weights = self.default_weights.copy()
        if emphasis_weights:
            for key, value in emphasis_weights.items():
                if key in self.weights:
                    self.weights[key] = value

            # 规范化权重总和为1.0
            weight_sum = sum(self.weights.values())
            if weight_sum > 0:
                for key in self.weights:
                    self.weights[key] /= weight_sum

    def compare(
        self,
        claude_result: Dict[str, Any],
        ollama_result: Dict[str, Any],
        debug_data: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        比较Claude和Ollama模型的分析结果

        Args:
            claude_result: Claude分析结果
            ollama_result: Ollama分析结果
            debug_data: 原始调试数据（可选）
            context: 分析上下文（可选）

        Returns:
            比较结果
        """
        # 提取关键内容
        claude_content = self._extract_result_content(claude_result)
        ollama_content = self._extract_result_content(ollama_result)

        # 计算处理时间
        claude_time = claude_result.get("processing_time", 10.0)
        ollama_time = ollama_result.get("processing_time", 5.0)

        # 计算比较指标
        metrics = self._calculate_metrics(claude_content, ollama_content, claude_time, ollama_time)

        # 构建比较结果
        comparison = {
            "metrics": {
                "content_similarity": metrics.content_similarity,
                "structure_similarity": metrics.structure_similarity,
                "time_efficiency": metrics.time_efficiency,
                "issue_detection_score": metrics.issue_detection_score,
                "vulnerability_detection_score": metrics.vulnerability_detection_score,
                "recommendation_quality": metrics.recommendation_quality,
                "claude_score": metrics.claude_score,
                "ollama_score": metrics.ollama_score,
                "ollama_efficiency": metrics.ollama_efficiency,
            },
            "performance": {
                "claude_time": claude_time,
                "ollama_time": ollama_time,
                "speed_ratio": claude_time / ollama_time if ollama_time > 0 else 1.0,
            },
            "content_analysis": self._analyze_content_differences(claude_content, ollama_content),
            "summary": self._generate_comparison_summary(metrics),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }

        # 如果提供了原始数据，添加到比较中
        if debug_data:
            sample_info = {
                "debug_data_length": len(debug_data),
                "debug_data_sample": (
                    debug_data[:500] + "..." if len(debug_data) > 500 else debug_data
                ),
            }

            if context:
                sample_info["context"] = context

            comparison["sample_info"] = sample_info

        # 添加原始结果
        if claude_result.get("result") and ollama_result.get("result"):
            comparison["original_results"] = {"claude": claude_content, "ollama": ollama_content}

        # 保存比较报告
        if self.save_reports and self.output_dir:
            self._save_comparison_report(comparison)

        return comparison

    def _extract_result_content(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """提取分析结果内容"""
        if "result" in result:
            return result["result"]

        if "raw_content" in result:
            # 尝试解析raw_content中的JSON
            try:
                content = result["raw_content"]

                # 尝试提取JSON部分
                json_match = re.search(r"```json\s*([\s\S]*?)\s*```", content)
                if json_match:
                    return json.loads(json_match.group(1))

                # 尝试直接解析
                return json.loads(content)
            except Exception:
                pass

        return {}

    def _calculate_metrics(
        self,
        claude_content: Dict[str, Any],
        ollama_content: Dict[str, Any],
        claude_time: float,
        ollama_time: float,
    ) -> ComparisonMetrics:
        """计算比较指标"""
        metrics = ComparisonMetrics()

        # 计算内容相似度
        metrics.content_similarity = self._calculate_content_similarity(
            claude_content, ollama_content
        )

        # 计算结构相似度
        metrics.structure_similarity = self._calculate_structure_similarity(
            claude_content, ollama_content
        )

        # 计算时间效率
        metrics.time_efficiency = self._calculate_time_efficiency(claude_time, ollama_time)

        # 计算问题检测评分
        metrics.issue_detection_score = self._calculate_issue_detection_score(
            claude_content, ollama_content
        )

        # 计算漏洞检测评分
        metrics.vulnerability_detection_score = self._calculate_vulnerability_detection_score(
            claude_content, ollama_content
        )

        # 计算建议质量评分
        metrics.recommendation_quality = self._calculate_recommendation_quality(
            claude_content, ollama_content
        )

        # 计算Claude总体评分
        # Claude被视为参考标准，得分固定为1.0
        metrics.claude_score = 1.0

        # 计算Ollama总体评分
        metrics.ollama_score = (
            self.weights["content_similarity"] * metrics.content_similarity
            + self.weights["structure_similarity"] * metrics.structure_similarity
            + self.weights["issue_detection_score"] * metrics.issue_detection_score
            + self.weights["vulnerability_detection_score"] * metrics.vulnerability_detection_score
            + self.weights["recommendation_quality"] * metrics.recommendation_quality
        )

        # 计算Ollama效率评分（综合考虑质量和速度）
        metrics.ollama_efficiency = 0.7 * metrics.ollama_score + 0.3 * metrics.time_efficiency

        return metrics

    def _calculate_content_similarity(
        self, claude_content: Dict[str, Any], ollama_content: Dict[str, Any]
    ) -> float:
        """计算内容相似度"""
        # 如果两者都有summary字段，计算其相似度
        if "summary" in claude_content and "summary" in ollama_content:
            claude_summary = str(claude_content["summary"]).lower()
            ollama_summary = str(ollama_content["summary"]).lower()

            # 使用序列匹配比率计算相似度
            matcher = difflib.SequenceMatcher(None, claude_summary, ollama_summary)
            return matcher.ratio()

        # 如果没有summary字段，转换整个内容为字符串并比较
        claude_str = json.dumps(claude_content, sort_keys=True).lower()
        ollama_str = json.dumps(ollama_content, sort_keys=True).lower()

        matcher = difflib.SequenceMatcher(None, claude_str, ollama_str)
        return matcher.ratio()

    def _calculate_structure_similarity(
        self, claude_content: Dict[str, Any], ollama_content: Dict[str, Any]
    ) -> float:
        """计算结构相似度"""
        # 获取两者的键集合
        claude_keys = set(claude_content.keys())
        ollama_keys = set(ollama_content.keys())

        if not claude_keys or not ollama_keys:
            return 0.0

        # 计算交集和并集
        intersection = claude_keys.intersection(ollama_keys)
        union = claude_keys.union(ollama_keys)

        # 计算Jaccard相似度
        return len(intersection) / len(union) if union else 0.0

    def _calculate_time_efficiency(self, claude_time: float, ollama_time: float) -> float:
        """计算时间效率"""
        if claude_time <= 0 or ollama_time <= 0:
            return 0.5  # 默认中等效率

        # 计算Claude与Ollama的时间比率
        # 如果Ollama更快，比率会大于1，表示Ollama更高效
        ratio = claude_time / ollama_time

        # 规范化到0-1范围
        # 通常，Ollama应该比Claude快，但不会快过10倍
        normalized_ratio = min(ratio / 5.0, 1.0)

        return normalized_ratio

    def _calculate_issue_detection_score(
        self, claude_content: Dict[str, Any], ollama_content: Dict[str, Any]
    ) -> float:
        """计算问题检测评分"""
        # 提取issues列表
        claude_issues = claude_content.get("issues", [])
        ollama_issues = ollama_content.get("issues", [])

        if not claude_issues:
            return 1.0  # 如果Claude没有检测到问题，Ollama的评分为最高

        # 如果Ollama没有检测到问题，但Claude检测到了
        if not ollama_issues:
            return 0.0

        # 比较问题数量
        ratio = min(len(ollama_issues) / len(claude_issues), 1.0)

        # 提取问题类型和描述
        claude_issue_texts = []
        for issue in claude_issues:
            issue_type = issue.get("type", "")
            issue_desc = issue.get("description", "")
            claude_issue_texts.append(f"{issue_type}: {issue_desc}".lower())

        ollama_issue_texts = []
        for issue in ollama_issues:
            issue_type = issue.get("type", "")
            issue_desc = issue.get("description", "")
            ollama_issue_texts.append(f"{issue_type}: {issue_desc}".lower())

        # 计算Ollama识别的问题与Claude识别的问题的匹配程度
        matches = 0
        for claude_text in claude_issue_texts:
            best_match = 0
            for ollama_text in ollama_issue_texts:
                matcher = difflib.SequenceMatcher(None, claude_text, ollama_text)
                match_ratio = matcher.ratio()
                best_match = max(best_match, match_ratio)

            # 如果最佳匹配大于0.7，认为是成功匹配
            if best_match > 0.7:
                matches += 1

        # 计算匹配率
        match_ratio = matches / len(claude_issue_texts) if claude_issue_texts else 0.0

        # 综合数量比和匹配率
        return 0.4 * ratio + 0.6 * match_ratio

    def _calculate_vulnerability_detection_score(
        self, claude_content: Dict[str, Any], ollama_content: Dict[str, Any]
    ) -> float:
        """计算漏洞检测评分"""
        # 提取vulnerabilities列表
        claude_vulns = claude_content.get("vulnerabilities", [])
        ollama_vulns = ollama_content.get("vulnerabilities", [])

        if not claude_vulns:
            return 1.0  # 如果Claude没有检测到漏洞，Ollama的评分为最高

        # 如果Ollama没有检测到漏洞，但Claude检测到了
        if not ollama_vulns:
            return 0.0

        # 比较漏洞数量
        ratio = min(len(ollama_vulns) / len(claude_vulns), 1.0)

        # 提取漏洞类型和描述
        claude_vuln_texts = []
        for vuln in claude_vulns:
            vuln_type = vuln.get("type", "")
            vuln_desc = vuln.get("description", "")
            claude_vuln_texts.append(f"{vuln_type}: {vuln_desc}".lower())

        ollama_vuln_texts = []
        for vuln in ollama_vulns:
            vuln_type = vuln.get("type", "")
            vuln_desc = vuln.get("description", "")
            ollama_vuln_texts.append(f"{vuln_type}: {vuln_desc}".lower())

        # 计算Ollama识别的漏洞与Claude识别的漏洞的匹配程度
        matches = 0
        for claude_text in claude_vuln_texts:
            best_match = 0
            for ollama_text in ollama_vuln_texts:
                matcher = difflib.SequenceMatcher(None, claude_text, ollama_text)
                match_ratio = matcher.ratio()
                best_match = max(best_match, match_ratio)

            # 如果最佳匹配大于0.7，认为是成功匹配
            if best_match > 0.7:
                matches += 1

        # 计算匹配率
        match_ratio = matches / len(claude_vuln_texts) if claude_vuln_texts else 0.0

        # 比漏洞检测更注重匹配率
        return 0.3 * ratio + 0.7 * match_ratio

    def _calculate_recommendation_quality(
        self, claude_content: Dict[str, Any], ollama_content: Dict[str, Any]
    ) -> float:
        """计算建议质量评分"""
        # 提取next_steps列表
        claude_steps = claude_content.get("next_steps", [])
        ollama_steps = ollama_content.get("next_steps", [])

        if not claude_steps:
            return 1.0  # 如果Claude没有提供建议，Ollama的评分为最高

        # 如果Ollama没有提供建议，但Claude提供了
        if not ollama_steps:
            return 0.0

        # 比较建议数量
        ratio = min(len(ollama_steps) / len(claude_steps), 1.0)

        # 将建议转换为小写文本列表
        claude_step_texts = [str(step).lower() for step in claude_steps]
        ollama_step_texts = [str(step).lower() for step in ollama_steps]

        # 计算Ollama建议与Claude建议的匹配程度
        matches = 0
        for claude_text in claude_step_texts:
            best_match = 0
            for ollama_text in ollama_step_texts:
                matcher = difflib.SequenceMatcher(None, claude_text, ollama_text)
                match_ratio = matcher.ratio()
                best_match = max(best_match, match_ratio)

            # 如果最佳匹配大于0.6，认为是成功匹配
            if best_match > 0.6:
                matches += 1

        # 计算匹配率
        match_ratio = matches / len(claude_step_texts) if claude_step_texts else 0.0

        # 综合数量比和匹配率
        return 0.3 * ratio + 0.7 * match_ratio

    def _analyze_content_differences(
        self, claude_content: Dict[str, Any], ollama_content: Dict[str, Any]
    ) -> Dict[str, Any]:
        """分析内容差异"""
        differences = {}

        # 比较summary
        if "summary" in claude_content and "summary" in ollama_content:
            claude_summary = str(claude_content["summary"])
            ollama_summary = str(ollama_content["summary"])

            matcher = difflib.SequenceMatcher(None, claude_summary, ollama_summary)
            if matcher.ratio() < 0.8:
                differences["summary"] = {
                    "claude": claude_summary,
                    "ollama": ollama_summary,
                    "similarity": matcher.ratio(),
                }

        # 比较issues
        claude_issues = claude_content.get("issues", [])
        ollama_issues = ollama_content.get("issues", [])

        if claude_issues or ollama_issues:
            if len(claude_issues) != len(ollama_issues):
                differences["issues_count"] = {
                    "claude": len(claude_issues),
                    "ollama": len(ollama_issues),
                }

            # 检查是否存在Claude发现但Ollama未发现的问题
            if claude_issues and ollama_issues:
                claude_issue_types = [issue.get("type", "").lower() for issue in claude_issues]
                ollama_issue_types = [issue.get("type", "").lower() for issue in ollama_issues]

                unique_to_claude = []
                for i, issue_type in enumerate(claude_issue_types):
                    if not any(
                        self._text_similarity(issue_type, ollama_type) > 0.7
                        for ollama_type in ollama_issue_types
                    ):
                        unique_to_claude.append(claude_issues[i])

                if unique_to_claude:
                    differences["unique_claude_issues"] = unique_to_claude

        # 比较vulnerabilities
        claude_vulns = claude_content.get("vulnerabilities", [])
        ollama_vulns = ollama_content.get("vulnerabilities", [])

        if claude_vulns or ollama_vulns:
            if len(claude_vulns) != len(ollama_vulns):
                differences["vulnerabilities_count"] = {
                    "claude": len(claude_vulns),
                    "ollama": len(ollama_vulns),
                }

            # 检查是否存在Claude发现但Ollama未发现的漏洞
            if claude_vulns and ollama_vulns:
                claude_vuln_types = [vuln.get("type", "").lower() for vuln in claude_vulns]
                ollama_vuln_types = [vuln.get("type", "").lower() for vuln in ollama_vulns]

                unique_to_claude = []
                for i, vuln_type in enumerate(claude_vuln_types):
                    if not any(
                        self._text_similarity(vuln_type, ollama_type) > 0.7
                        for ollama_type in ollama_vuln_types
                    ):
                        unique_to_claude.append(claude_vulns[i])

                if unique_to_claude:
                    differences["unique_claude_vulnerabilities"] = unique_to_claude

        return differences

    def _text_similarity(self, text1: str, text2: str) -> float:
        """计算文本相似度"""
        matcher = difflib.SequenceMatcher(None, text1, text2)
        return matcher.ratio()

    def _generate_comparison_summary(self, metrics: ComparisonMetrics) -> Dict[str, Any]:
        """生成比较总结"""
        # 确定Ollama效果分类
        if metrics.ollama_score >= 0.9:
            quality_category = "优秀"
        elif metrics.ollama_score >= 0.75:
            quality_category = "良好"
        elif metrics.ollama_score >= 0.6:
            quality_category = "一般"
        else:
            quality_category = "较差"

        # 确定Ollama效率分类
        if metrics.time_efficiency >= 0.9:
            efficiency_category = "极高"
        elif metrics.time_efficiency >= 0.7:
            efficiency_category = "很高"
        elif metrics.time_efficiency >= 0.5:
            efficiency_category = "中等"
        else:
            efficiency_category = "较低"

        # 生成总结
        summary = {
            "quality_category": quality_category,
            "efficiency_category": efficiency_category,
            "overall_efficiency": metrics.ollama_efficiency,
            "replace_rating": self._calculate_replace_rating(metrics),
            "improvement_areas": self._identify_improvement_areas(metrics),
        }

        return summary

    def _calculate_replace_rating(self, metrics: ComparisonMetrics) -> str:
        """计算替代评级"""
        # 综合考虑Ollama的质量和效率
        combined_score = metrics.ollama_efficiency

        if combined_score >= 0.85:
            return "可完全替代Claude"
        if combined_score >= 0.75:
            return "可在大多数情况下替代Claude"
        if combined_score >= 0.65:
            return "可在非关键分析中替代Claude"
        if combined_score >= 0.5:
            return "可作为Claude的补充使用"
        return "建议继续使用Claude进行分析"

    def _identify_improvement_areas(self, metrics: ComparisonMetrics) -> List[str]:
        """识别需要改进的领域"""
        areas = []

        if metrics.issue_detection_score < 0.6:
            areas.append("问题检测能力")

        if metrics.vulnerability_detection_score < 0.7:
            areas.append("漏洞识别能力")

        if metrics.recommendation_quality < 0.6:
            areas.append("建议质量")

        if metrics.content_similarity < 0.5:
            areas.append("内容表达一致性")

        return areas

    def _save_comparison_report(self, comparison: Dict[str, Any]) -> str:
        """保存比较报告"""
        if not self.output_dir:
            return ""

        # 创建文件名
        timestamp = int(time.time())
        filename = f"model_comparison_{timestamp}.json"
        report_path = os.path.join(self.output_dir, filename)

        # 保存报告
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(comparison, f, indent=2, ensure_ascii=False)

        logger.info(f"已保存比较报告: {report_path}")
        return report_path


def batch_compare_models(
    learning_manager: Any, test_samples: List[Dict[str, Any]], output_dir: str
) -> Dict[str, Any]:
    """
    批量比较模型在多个测试样本上的表现

    Args:
        learning_manager: LearningManager实例
        test_samples: 测试样本列表
        output_dir: 输出目录

    Returns:
        批量比较结果
    """
    # 创建输出目录
    os.makedirs(output_dir, exist_ok=True)

    # 创建比较器
    comparator = ModelComparator(output_dir=output_dir)

    # 结果统计
    batch_results = {
        "samples": [],
        "metrics_summary": {
            "content_similarity": [],
            "structure_similarity": [],
            "time_efficiency": [],
            "issue_detection_score": [],
            "vulnerability_detection_score": [],
            "recommendation_quality": [],
            "ollama_score": [],
            "ollama_efficiency": [],
        },
        "time_summary": {"claude_time": [], "ollama_time": [], "speed_ratio": []},
        "replacement_categories": {
            "可完全替代Claude": 0,
            "可在大多数情况下替代Claude": 0,
            "可在非关键分析中替代Claude": 0,
            "可作为Claude的补充使用": 0,
            "建议继续使用Claude进行分析": 0,
        },
    }

    # 对每个样本进行比较
    for i, sample in enumerate(test_samples):
        debug_data = sample.get("debug_data", "")
        context = sample.get("context")

        logger.info(f"比较样本 {i + 1}/{len(test_samples)}")

        try:
            # 使用Claude分析
            claude_result = learning_manager.analyze_with_claude(debug_data, context)

            # 使用Ollama分析
            ollama_result = learning_manager.analyze_with_ollama(debug_data, context)

            # 比较结果
            comparison = comparator.compare(
                claude_result=claude_result,
                ollama_result=ollama_result,
                debug_data=debug_data,
                context=context,
            )

            # 记录样本结果
            sample_result = {
                "sample_id": i + 1,
                "metrics": comparison["metrics"],
                "performance": comparison["performance"],
                "summary": comparison["summary"],
            }

            batch_results["samples"].append(sample_result)

            # 更新指标汇总
            for metric_name in batch_results["metrics_summary"]:
                batch_results["metrics_summary"][metric_name].append(
                    comparison["metrics"][metric_name]
                )

            # 更新时间汇总
            for time_name in batch_results["time_summary"]:
                batch_results["time_summary"][time_name].append(
                    comparison["performance"][time_name]
                )

            # 更新替代类别统计
            replace_rating = comparison["summary"]["replace_rating"]
            if replace_rating in batch_results["replacement_categories"]:
                batch_results["replacement_categories"][replace_rating] += 1

        except Exception as e:
            logger.error(f"比较样本 {i + 1} 时出错: {e}")

    # 计算汇总统计
    for metric_name, values in batch_results["metrics_summary"].items():
        if values:
            batch_results["metrics_summary"][metric_name] = {
                "mean": sum(values) / len(values),
                "min": min(values),
                "max": max(values),
            }

    for time_name, values in batch_results["time_summary"].items():
        if values:
            batch_results["time_summary"][time_name] = {
                "mean": sum(values) / len(values),
                "min": min(values),
                "max": max(values),
            }

    # 计算综合结论
    if batch_results["samples"]:
        mean_ollama_score = batch_results["metrics_summary"]["ollama_score"]["mean"]
        mean_efficiency = batch_results["metrics_summary"]["ollama_efficiency"]["mean"]
        mean_time_ratio = batch_results["time_summary"]["speed_ratio"]["mean"]

        batch_results["conclusion"] = {
            "mean_ollama_score": mean_ollama_score,
            "mean_efficiency": mean_efficiency,
            "mean_time_ratio": mean_time_ratio,
            "recommendation": _generate_overall_recommendation(mean_ollama_score, mean_efficiency),
            "test_date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "sample_count": len(test_samples),
        }

    # 保存批量比较结果
    report_path = os.path.join(output_dir, f"batch_comparison_{int(time.time())}.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(batch_results, f, indent=2, ensure_ascii=False)

    logger.info(f"已保存批量比较报告: {report_path}")
    return batch_results


def _generate_overall_recommendation(mean_score: float, mean_efficiency: float) -> str:
    """生成整体推荐结论"""
    combined_score = 0.6 * mean_score + 0.4 * mean_efficiency

    if combined_score >= 0.85:
        return "推荐使用Ollama作为主要分析模型，显著提高分析效率"
    if combined_score >= 0.75:
        return "推荐使用自动模式，优先Ollama分析，关键场景回退到Claude"
    if combined_score >= 0.65:
        return "建议使用自动模式，但加强对Ollama结果的监控和验证"
    if combined_score >= 0.5:
        return "建议使用Claude作为主要分析模型，在非关键分析中尝试Ollama"
    return "建议继续使用Claude进行分析，同时加强Ollama模型的训练"
