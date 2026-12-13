#!/usr/bin/env python3
"""
Enhanced Prompt Engineering System
================================

高级提示工程管理系统，支持：
- 动态提示优化和适配
- 提示性能跟踪和分析
- A/B测试和版本管理
- 上下文感知的提示生成
- 与微调系统的集成
- 多语言和多模型支持

作者: Claude
日期: 2025-06-05
版本: 2.0
"""

import asyncio
import concurrent.futures
import hashlib
import json
import logging
import os
import statistics
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from string import Template
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class PromptType(Enum):
    """提示类型枚举"""

    SECURITY_ANALYSIS = "security_analysis"
    VULNERABILITY_DETECTION = "vulnerability_detection"
    BINARY_ANALYSIS = "binary_analysis"
    APK_ANALYSIS = "apk_analysis"
    CODE_REVIEW = "code_review"
    MALWARE_DETECTION = "malware_detection"
    CRYPTOGRAPHIC_ANALYSIS = "cryptographic_analysis"
    DYNAMIC_BEHAVIOR = "dynamic_behavior"
    STATIC_ANALYSIS = "static_analysis"
    THREAT_MODELING = "threat_modeling"
    COMPLIANCE_CHECK = "compliance_check"
    CUSTOM = "custom"


class OptimizationStrategy(Enum):
    """优化策略枚举"""

    ZERO_SHOT = "zero_shot"  # 零样本
    FEW_SHOT = "few_shot"  # 少样本
    CHAIN_OF_THOUGHT = "chain_of_thought"  # 思维链
    SELF_CONSISTENCY = "self_consistency"  # 自一致性
    TREE_OF_THOUGHTS = "tree_of_thoughts"  # 思维树
    REACT = "react"  # ReAct推理
    ADAPTIVE = "adaptive"  # 自适应


@dataclass
class PromptMetrics:
    """提示性能指标"""

    prompt_id: str
    execution_count: int = 0
    total_response_time: float = 0.0
    success_rate: float = 0.0
    accuracy_score: float = 0.0
    user_satisfaction: float = 0.0
    token_efficiency: float = 0.0
    false_positive_rate: float = 0.0
    false_negative_rate: float = 0.0
    last_updated: float = field(default_factory=time.time)

    def update_metrics(
        self, response_time: float, success: bool, accuracy: float = None, user_rating: float = None
    ):
        """更新指标"""
        self.execution_count += 1
        self.total_response_time += response_time

        # 更新成功率
        if success:
            self.success_rate = (
                (self.success_rate * (self.execution_count - 1)) + 1
            ) / self.execution_count
        else:
            self.success_rate = (
                self.success_rate * (self.execution_count - 1)
            ) / self.execution_count

        # 更新准确率
        if accuracy is not None:
            if self.accuracy_score == 0:
                self.accuracy_score = accuracy
            else:
                self.accuracy_score = (self.accuracy_score + accuracy) / 2

        # 更新用户满意度
        if user_rating is not None:
            if self.user_satisfaction == 0:
                self.user_satisfaction = user_rating
            else:
                self.user_satisfaction = (self.user_satisfaction + user_rating) / 2

        self.last_updated = time.time()

    def get_average_response_time(self) -> float:
        """获取平均响应时间"""
        if self.execution_count == 0:
            return 0.0
        return self.total_response_time / self.execution_count

    def get_performance_score(self) -> float:
        """计算综合性能分数"""
        weights = {
            "success_rate": 0.3,
            "accuracy_score": 0.25,
            "user_satisfaction": 0.2,
            "token_efficiency": 0.15,
            "response_time": 0.1,
        }

        # 响应时间分数（越快越好，归一化到0-1）
        avg_time = self.get_average_response_time()
        time_score = max(0, 1 - (avg_time / 30))  # 30秒为基准

        # 计算加权分数
        score = (
            weights["success_rate"] * self.success_rate
            + weights["accuracy_score"] * self.accuracy_score
            + weights["user_satisfaction"] * self.user_satisfaction
            + weights["token_efficiency"] * self.token_efficiency
            + weights["response_time"] * time_score
        )

        return min(1.0, max(0.0, score))


@dataclass
class PromptTemplate:
    """提示模板数据类"""

    id: str
    name: str
    type: PromptType
    template: str
    description: str = ""
    version: str = "1.0"
    strategy: OptimizationStrategy = OptimizationStrategy.ZERO_SHOT
    variables: List[str] = field(default_factory=list)
    examples: List[Dict[str, str]] = field(default_factory=list)
    constraints: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    is_active: bool = True

    def __post_init__(self) -> None:
        """初始化后处理"""
        if not self.variables:
            self.variables = self._extract_variables()

    def _extract_variables(self) -> List[str]:
        """从模板中提取变量"""
        import re

        variables = re.findall(r"\$\{(\w+)\}", self.template)
        return list(set(variables))

    def validate(self) -> Tuple[bool, List[str]]:
        """验证模板"""
        errors = []

        # 检查必需字段
        if not self.template.strip():
            errors.append("模板内容不能为空")

        if not self.name.strip():
            errors.append("模板名称不能为空")

        # 检查变量一致性
        template_vars = set(self._extract_variables())
        declared_vars = set(self.variables)

        if template_vars != declared_vars:
            errors.append(f"模板变量不一致: {template_vars} vs {declared_vars}")

        # 检查示例
        for i, example in enumerate(self.examples):
            example_vars = set(example.keys())
            if not example_vars.issuperset(template_vars):
                missing = template_vars - example_vars
                errors.append(f"示例 {i + 1} 缺少变量: {missing}")

        return len(errors) == 0, errors

    def render(self, context: Dict[str, Any]) -> str:
        """渲染模板"""
        try:
            template = Template(self.template)

            # 检查必需变量
            missing_vars = set(self.variables) - set(context.keys())
            if missing_vars:
                raise ValueError(f"缺少必需变量: {missing_vars}")

            # 应用优化策略
            rendered = self._apply_optimization_strategy(template, context)

            return rendered

        except Exception as e:
            logger.error(f"渲染模板失败 {self.id}: {e}")
            raise

    def _apply_optimization_strategy(self, template: Template, context: Dict[str, Any]) -> str:
        """应用优化策略"""

        if self.strategy == OptimizationStrategy.FEW_SHOT:
            # 添加示例
            examples_text = self._format_examples()
            context["examples"] = examples_text

        elif self.strategy == OptimizationStrategy.CHAIN_OF_THOUGHT:
            # 添加思维链提示
            context["thinking_prompt"] = "让我们一步步思考这个问题："

        elif self.strategy == OptimizationStrategy.SELF_CONSISTENCY:
            # 添加自一致性提示
            context["consistency_prompt"] = "请从多个角度分析这个问题，确保结论的一致性："

        elif self.strategy == OptimizationStrategy.TREE_OF_THOUGHTS:
            # 添加思维树提示
            context["tree_prompt"] = "请考虑多种可能的分析路径，并选择最佳路径："

        elif self.strategy == OptimizationStrategy.REACT:
            # 添加ReAct推理提示
            context["react_prompt"] = (
                "思考(Thought) -> 行动(Action) -> 观察(Observation) -> 反思(Reflection)："
            )

        return template.safe_substitute(context)

    def _format_examples(self) -> str:
        """格式化示例"""
        if not self.examples:
            return ""

        examples_text = "以下是一些示例：\n\n"
        for i, example in enumerate(self.examples, 1):
            examples_text += f"示例 {i}:\n"
            for key, value in example.items():
                examples_text += f"{key}: {value}\n"
            examples_text += "\n"

        return examples_text


class PromptVersionManager:
    """提示版本管理器"""

    def __init__(self, storage_dir: str) -> None:
        self.storage_dir = storage_dir
        self.versions: Dict[str, List[PromptTemplate]] = {}
        os.makedirs(storage_dir, exist_ok=True)
        self._load_versions()

    def _load_versions(self) -> None:
        """加载版本历史"""
        versions_file = os.path.join(self.storage_dir, "versions.json")
        if os.path.exists(versions_file):
            try:
                with open(versions_file, encoding="utf-8") as f:
                    data = json.load(f)
                    for prompt_id, versions in data.items():
                        self.versions[prompt_id] = [
                            PromptTemplate(**version) for version in versions
                        ]
            except Exception as e:
                logger.error(f"加载版本历史失败: {e}")

    def save_version(self, template: PromptTemplate) -> None:
        """保存版本"""
        if template.id not in self.versions:
            self.versions[template.id] = []

        # 添加新版本
        self.versions[template.id].append(template)

        # 限制版本数量（保留最新10个版本）
        if len(self.versions[template.id]) > 10:
            self.versions[template.id] = self.versions[template.id][-10:]

        self._save_versions()

    def _save_versions(self) -> None:
        """保存版本到文件"""
        versions_file = os.path.join(self.storage_dir, "versions.json")
        try:
            data = {}
            for prompt_id, versions in self.versions.items():
                data[prompt_id] = [asdict(template) for template in versions]

            with open(versions_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)

        except Exception as e:
            logger.error(f"保存版本历史失败: {e}")

    def get_version(self, template_id: str, version: str = None) -> Optional[PromptTemplate]:
        """获取指定版本"""
        if template_id not in self.versions:
            return None

        versions = self.versions[template_id]
        if not versions:
            return None

        if version is None:
            return versions[-1]  # 返回最新版本

        for template in versions:
            if template.version == version:
                return template

        return None

    def list_versions(self, template_id: str) -> List[str]:
        """列出所有版本"""
        if template_id not in self.versions:
            return []

        return [template.version for template in self.versions[template_id]]


class PromptOptimizer:
    """提示优化器"""

    def __init__(self, metrics_storage: str) -> None:
        self.metrics_storage = metrics_storage
        self.metrics: Dict[str, PromptMetrics] = {}
        self._load_metrics()

    def _load_metrics(self) -> None:
        """加载性能指标"""
        metrics_file = os.path.join(self.metrics_storage, "metrics.json")
        if os.path.exists(metrics_file):
            try:
                with open(metrics_file, encoding="utf-8") as f:
                    data = json.load(f)
                    for prompt_id, metrics_data in data.items():
                        self.metrics[prompt_id] = PromptMetrics(**metrics_data)
            except Exception as e:
                logger.error(f"加载性能指标失败: {e}")

    def record_execution(
        self,
        prompt_id: str,
        response_time: float,
        success: bool,
        accuracy: float = None,
        user_rating: float = None,
    ):
        """记录执行结果"""
        if prompt_id not in self.metrics:
            self.metrics[prompt_id] = PromptMetrics(prompt_id=prompt_id)

        self.metrics[prompt_id].update_metrics(
            response_time=response_time, success=success, accuracy=accuracy, user_rating=user_rating
        )

        self._save_metrics()

    def _save_metrics(self) -> None:
        """保存性能指标"""
        os.makedirs(self.metrics_storage, exist_ok=True)
        metrics_file = os.path.join(self.metrics_storage, "metrics.json")

        try:
            data = {}
            for prompt_id, metrics in self.metrics.items():
                data[prompt_id] = asdict(metrics)

            with open(metrics_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)

        except Exception as e:
            logger.error(f"保存性能指标失败: {e}")

    def analyze_performance(self, prompt_id: str) -> Dict[str, Any]:
        """分析性能"""
        if prompt_id not in self.metrics:
            return {"error": "无性能数据"}

        metrics = self.metrics[prompt_id]

        return {
            "performance_score": metrics.get_performance_score(),
            "execution_count": metrics.execution_count,
            "success_rate": metrics.success_rate,
            "average_response_time": metrics.get_average_response_time(),
            "accuracy_score": metrics.accuracy_score,
            "user_satisfaction": metrics.user_satisfaction,
            "recommendations": self._generate_recommendations(metrics),
        }

    def _generate_recommendations(self, metrics: PromptMetrics) -> List[str]:
        """生成优化建议"""
        recommendations = []

        if metrics.success_rate < 0.8:
            recommendations.append("考虑简化提示内容或增加更多上下文")

        if metrics.get_average_response_time() > 10:
            recommendations.append("优化提示长度以减少响应时间")

        if metrics.accuracy_score < 0.7:
            recommendations.append("考虑使用少样本学习或思维链策略")

        if metrics.user_satisfaction < 0.7:
            recommendations.append("改进输出格式和表达方式")

        if metrics.false_positive_rate > 0.2:
            recommendations.append("增加约束条件以减少误报")

        return recommendations

    def suggest_optimization_strategy(self, prompt_id: str) -> OptimizationStrategy:
        """建议优化策略"""
        if prompt_id not in self.metrics:
            return OptimizationStrategy.ZERO_SHOT

        metrics = self.metrics[prompt_id]

        # 基于性能指标选择策略
        if metrics.accuracy_score < 0.6:
            return OptimizationStrategy.FEW_SHOT
        if metrics.success_rate < 0.7:
            return OptimizationStrategy.CHAIN_OF_THOUGHT
        if metrics.user_satisfaction < 0.7:
            return OptimizationStrategy.SELF_CONSISTENCY
        return OptimizationStrategy.ADAPTIVE


class ABTestManager:
    """A/B测试管理器"""

    def __init__(self, storage_dir: str) -> None:
        self.storage_dir = storage_dir
        self.active_tests: Dict[str, Dict[str, Any]] = {}
        os.makedirs(storage_dir, exist_ok=True)
        self._load_tests()

    def _load_tests(self) -> None:
        """加载A/B测试"""
        tests_file = os.path.join(self.storage_dir, "ab_tests.json")
        if os.path.exists(tests_file):
            try:
                with open(tests_file, encoding="utf-8") as f:
                    self.active_tests = json.load(f)
            except Exception as e:
                logger.error(f"加载A/B测试失败: {e}")

    def create_test(
        self,
        name: str,
        prompt_a_id: str,
        prompt_b_id: str,
        traffic_split: float = 0.5,
        duration_days: int = 7,
    ) -> str:
        """创建A/B测试"""
        test_id = str(uuid.uuid4())

        test_config = {
            "name": name,
            "prompt_a_id": prompt_a_id,
            "prompt_b_id": prompt_b_id,
            "traffic_split": traffic_split,
            "start_time": time.time(),
            "end_time": time.time() + (duration_days * 24 * 3600),
            "results": {"a": [], "b": []},
            "status": "active",
        }

        self.active_tests[test_id] = test_config
        self._save_tests()

        logger.info(f"创建A/B测试: {test_id} - {name}")
        return test_id

    def get_prompt_for_test(self, test_id: str) -> str:
        """获取测试中的提示ID"""
        if test_id not in self.active_tests:
            raise ValueError(f"A/B测试不存在: {test_id}")

        test = self.active_tests[test_id]

        # 检查测试是否过期
        if time.time() > test["end_time"]:
            test["status"] = "expired"
            self._save_tests()
            return test["prompt_a_id"]  # 默认返回A版本

        # 根据流量分配选择提示
        import random

        if random.random() < test["traffic_split"]:
            return test["prompt_a_id"]
        return test["prompt_b_id"]

    def record_test_result(
        self,
        test_id: str,
        prompt_id: str,
        success: bool,
        response_time: float,
        user_rating: float = None,
    ):
        """记录测试结果"""
        if test_id not in self.active_tests:
            return

        test = self.active_tests[test_id]
        result = {
            "timestamp": time.time(),
            "success": success,
            "response_time": response_time,
            "user_rating": user_rating,
        }

        if prompt_id == test["prompt_a_id"]:
            test["results"]["a"].append(result)
        elif prompt_id == test["prompt_b_id"]:
            test["results"]["b"].append(result)

        self._save_tests()

    def analyze_test_results(self, test_id: str) -> Dict[str, Any]:
        """分析测试结果"""
        if test_id not in self.active_tests:
            return {"error": "测试不存在"}

        test = self.active_tests[test_id]
        results_a = test["results"]["a"]
        results_b = test["results"]["b"]

        if not results_a or not results_b:
            return {"error": "测试数据不足"}

        # 计算指标
        def calculate_metrics(results: Any) -> Any:
            success_rate = sum(1 for r in results if r["success"]) / len(results)
            avg_response_time = statistics.mean(r["response_time"] for r in results)
            user_ratings = [r["user_rating"] for r in results if r["user_rating"] is not None]
            avg_rating = statistics.mean(user_ratings) if user_ratings else 0

            return {
                "success_rate": success_rate,
                "avg_response_time": avg_response_time,
                "avg_user_rating": avg_rating,
                "sample_size": len(results),
            }

        metrics_a = calculate_metrics(results_a)
        metrics_b = calculate_metrics(results_b)

        # 统计显著性检验（简化版）
        significance = self._calculate_significance(results_a, results_b)

        return {
            "test_name": test["name"],
            "status": test["status"],
            "metrics_a": metrics_a,
            "metrics_b": metrics_b,
            "winner": self._determine_winner(metrics_a, metrics_b),
            "significance": significance,
            "recommendation": self._generate_test_recommendation(
                metrics_a, metrics_b, significance
            ),
        }

    def _calculate_significance(self, results_a: List[Dict], results_b: List[Dict]) -> float:
        """计算统计显著性（简化版）"""
        # 这里应该使用适当的统计检验（如t检验）
        # 为简化，返回基于样本大小的置信度估计
        total_samples = len(results_a) + len(results_b)
        return min(0.95, total_samples / 100)

    def _determine_winner(self, metrics_a: Dict, metrics_b: Dict) -> str:
        """确定获胜者"""
        score_a = (
            metrics_a["success_rate"] * 0.4
            + (1 - min(metrics_a["avg_response_time"] / 30, 1)) * 0.3
            + metrics_a["avg_user_rating"] / 5 * 0.3
        )

        score_b = (
            metrics_b["success_rate"] * 0.4
            + (1 - min(metrics_b["avg_response_time"] / 30, 1)) * 0.3
            + metrics_b["avg_user_rating"] / 5 * 0.3
        )

        if abs(score_a - score_b) < 0.05:
            return "tie"
        if score_a > score_b:
            return "a"
        return "b"

    def _generate_test_recommendation(
        self, metrics_a: Dict, metrics_b: Dict, significance: float
    ) -> str:
        """生成测试建议"""
        if significance < 0.8:
            return "需要更多数据才能得出可靠结论"

        winner = self._determine_winner(metrics_a, metrics_b)

        if winner == "tie":
            return "两个版本性能相近，可以选择任一版本"
        if winner == "a":
            return "建议采用版本A，在关键指标上表现更好"
        return "建议采用版本B，在关键指标上表现更好"

    def _save_tests(self) -> None:
        """保存A/B测试"""
        tests_file = os.path.join(self.storage_dir, "ab_tests.json")
        try:
            with open(tests_file, "w", encoding="utf-8") as f:
                json.dump(self.active_tests, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.error(f"保存A/B测试失败: {e}")


class EnhancedPromptManager:
    """增强提示工程管理器"""

    def __init__(self, storage_dir: str = "data/prompt_engineering") -> None:
        """初始化管理器"""
        self.storage_dir = storage_dir
        os.makedirs(storage_dir, exist_ok=True)

        # 初始化子组件
        self.templates: Dict[str, PromptTemplate] = {}
        self.version_manager = PromptVersionManager(os.path.join(storage_dir, "versions"))
        self.optimizer = PromptOptimizer(os.path.join(storage_dir, "metrics"))
        self.ab_test_manager = ABTestManager(os.path.join(storage_dir, "ab_tests"))

        # 加载模板
        self._load_templates()

        # 注册内置模板
        self._register_builtin_templates()

        logger.info(f"增强提示管理器初始化完成，已加载 {len(self.templates)} 个模板")

    def _load_templates(self) -> None:
        """加载模板"""
        templates_file = os.path.join(self.storage_dir, "templates.json")
        if os.path.exists(templates_file):
            try:
                with open(templates_file, encoding="utf-8") as f:
                    data = json.load(f)
                    for template_data in data:
                        template = PromptTemplate(**template_data)
                        self.templates[template.id] = template
            except Exception as e:
                logger.error(f"加载模板失败: {e}")

    def _save_templates(self) -> None:
        """保存模板"""
        templates_file = os.path.join(self.storage_dir, "templates.json")
        try:
            data = [asdict(template) for template in self.templates.values()]
            with open(templates_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.error(f"保存模板失败: {e}")

    def create_template(
        self,
        name: str,
        template_type: PromptType,
        template_content: str,
        description: str = "",
        strategy: OptimizationStrategy = OptimizationStrategy.ZERO_SHOT,
        examples: List[Dict[str, str]] = None,
    ) -> str:
        """创建新模板"""

        template_id = str(uuid.uuid4())

        template = PromptTemplate(
            id=template_id,
            name=name,
            type=template_type,
            template=template_content,
            description=description,
            strategy=strategy,
            examples=examples or [],
        )

        # 验证模板
        is_valid, errors = template.validate()
        if not is_valid:
            raise ValueError(f"模板验证失败: {errors}")

        # 保存模板
        self.templates[template_id] = template
        self.version_manager.save_version(template)
        self._save_templates()

        logger.info(f"创建模板: {template_id} - {name}")
        return template_id

    def get_template(self, template_id: str) -> Optional[PromptTemplate]:
        """获取模板"""
        return self.templates.get(template_id)

    def update_template(self, template_id: str, **updates: Any) -> bool:
        """更新模板"""
        if template_id not in self.templates:
            return False

        template = self.templates[template_id]

        # 创建新版本
        new_version = PromptTemplate(
            id=template_id,
            name=updates.get("name", template.name),
            type=updates.get("type", template.type),
            template=updates.get("template", template.template),
            description=updates.get("description", template.description),
            strategy=updates.get("strategy", template.strategy),
            examples=updates.get("examples", template.examples),
            version=f"{float(template.version) + 0.1:.1f}",
            updated_at=time.time(),
        )

        # 验证新版本
        is_valid, errors = new_version.validate()
        if not is_valid:
            raise ValueError(f"模板更新验证失败: {errors}")

        # 保存更新
        self.templates[template_id] = new_version
        self.version_manager.save_version(new_version)
        self._save_templates()

        return True

    def render_prompt(
        self, template_id: str, context: Dict[str, Any], use_ab_test: str = None
    ) -> Tuple[str, str]:
        """渲染提示"""

        # 如果有A/B测试，选择相应的模板
        if use_ab_test:
            try:
                actual_template_id = self.ab_test_manager.get_prompt_for_test(use_ab_test)
                template_id = actual_template_id
            except Exception as e:
                logger.warning(f"A/B测试失败，使用原模板: {e}")

        # 获取模板
        template = self.templates.get(template_id)
        if not template:
            raise ValueError(f"模板不存在: {template_id}")

        # 检查模板是否活跃
        if not template.is_active:
            raise ValueError(f"模板已禁用: {template_id}")

        # 应用动态优化
        optimized_template = self._apply_dynamic_optimization(template)

        # 渲染模板
        start_time = time.time()
        try:
            rendered = optimized_template.render(context)
            success = True
        except Exception as e:
            logger.error(f"渲染失败: {e}")
            rendered = f"模板渲染失败: {e!s}"
            success = False

        # 记录性能
        response_time = time.time() - start_time
        self.optimizer.record_execution(
            prompt_id=template_id, response_time=response_time, success=success
        )

        return rendered, template_id

    def _apply_dynamic_optimization(self, template: PromptTemplate) -> PromptTemplate:
        """应用动态优化"""

        # 获取性能分析
        performance = self.optimizer.analyze_performance(template.id)

        # 如果性能不佳，建议新的优化策略
        if "performance_score" in performance and performance["performance_score"] < 0.7:
            suggested_strategy = self.optimizer.suggest_optimization_strategy(template.id)

            if suggested_strategy != template.strategy:
                # 创建优化版本（不保存，仅用于此次渲染）
                optimized_template = PromptTemplate(
                    id=template.id,
                    name=template.name,
                    type=template.type,
                    template=template.template,
                    description=template.description,
                    strategy=suggested_strategy,
                    examples=template.examples,
                    version=template.version,
                    variables=template.variables,
                )

                logger.info(f"为模板 {template.id} 动态应用优化策略: {suggested_strategy.value}")
                return optimized_template

        return template

    def analyze_template_performance(self, template_id: str) -> Dict[str, Any]:
        """分析模板性能"""
        return self.optimizer.analyze_performance(template_id)

    def create_ab_test(
        self,
        name: str,
        template_a_id: str,
        template_b_id: str,
        traffic_split: float = 0.5,
        duration_days: int = 7,
    ) -> str:
        """创建A/B测试"""
        return self.ab_test_manager.create_test(
            name=name,
            prompt_a_id=template_a_id,
            prompt_b_id=template_b_id,
            traffic_split=traffic_split,
            duration_days=duration_days,
        )

    def get_ab_test_results(self, test_id: str) -> Dict[str, Any]:
        """获取A/B测试结果"""
        return self.ab_test_manager.analyze_test_results(test_id)

    def list_templates(
        self, template_type: PromptType = None, active_only: bool = True
    ) -> List[Dict[str, Any]]:
        """列出模板"""
        templates = []

        for template in self.templates.values():
            if active_only and not template.is_active:
                continue

            if template_type and template.type != template_type:
                continue

            # 获取性能信息
            performance = self.optimizer.analyze_performance(template.id)

            template_info = {
                "id": template.id,
                "name": template.name,
                "type": template.type.value,
                "description": template.description,
                "version": template.version,
                "strategy": template.strategy.value,
                "created_at": template.created_at,
                "updated_at": template.updated_at,
                "performance_score": performance.get("performance_score", 0.0),
                "execution_count": performance.get("execution_count", 0),
            }

            templates.append(template_info)

        # 按性能分数排序
        templates.sort(key=lambda x: x["performance_score"], reverse=True)

        return templates

    def get_optimization_recommendations(self) -> Dict[str, List[str]]:
        """获取优化建议"""
        recommendations = {}

        for template_id, template in self.templates.items():
            if not template.is_active:
                continue

            performance = self.optimizer.analyze_performance(template_id)
            if "recommendations" in performance:
                recommendations[template_id] = {
                    "template_name": template.name,
                    "recommendations": performance["recommendations"],
                    "performance_score": performance.get("performance_score", 0.0),
                }

        return recommendations

    def _register_builtin_templates(self) -> None:
        """注册内置模板"""

        # 如果已有模板，跳过注册
        if self.templates:
            return

        # 高级安全分析模板
        self.create_template(
            name="高级安全分析",
            template_type=PromptType.SECURITY_ANALYSIS,
            template_content="""
# 高级安全分析任务

## 分析目标
对以下${target_type}进行深度安全分析：

## 输入数据
```
${input_data}
```

## 分析要求
1. **威胁建模**: 识别潜在攻击向量和威胁场景
2. **漏洞检测**: 发现已知和潜在的安全漏洞
3. **风险评估**: 评估每个发现的风险等级和影响
4. **合规检查**: 对照安全标准和最佳实践
5. **修复建议**: 提供具体、可执行的修复方案

## 输出格式
请以结构化JSON格式返回分析结果：

```json
{
  "executive_summary": "执行摘要",
  "threat_model": {
    "attack_vectors": [{"vector": "攻击向量", "likelihood": "high/medium/low", "impact": "描述"}],
    "threat_actors": ["威胁主体1", "威胁主体2"],
    "attack_scenarios": [{"scenario": "攻击场景", "steps": ["步骤1", "步骤2"]}]
  },
  "vulnerabilities": [
    {
      "id": "VULN-001",
      "name": "漏洞名称",
      "description": "详细描述",
      "severity": "critical/high/medium/low",
      "cvss_score": 9.8,
      "cwe_id": "CWE-89",
      "affected_components": ["组件1", "组件2"],
      "exploitation_complexity": "low/medium/high",
      "proof_of_concept": "PoC描述或代码",
      "remediation": "修复建议"
    }
  ],
  "risk_assessment": {
    "overall_risk": "critical/high/medium/low",
    "business_impact": "业务影响描述",
    "technical_impact": "技术影响描述",
    "risk_factors": ["因素1", "因素2"]
  },
  "compliance": {
    "standards": ["OWASP", "NIST", "ISO27001"],
    "violations": [{"standard": "标准", "requirement": "要求", "status": "compliant/non-compliant"}]
  },
  "recommendations": [
    {
      "priority": "high/medium/low",
      "category": "technical/process/policy",
      "description": "建议描述",
      "implementation_effort": "low/medium/high",
      "estimated_cost": "成本估算"
    }
  ]
}
```

## 特殊要求
- 使用最新的威胁情报和漏洞数据库
- 考虑零日漏洞的可能性
- 提供可操作的安全建议
- 评估修复的成本效益比
""",
            description="全面的安全分析模板，包含威胁建模、漏洞检测、风险评估等",
            strategy=OptimizationStrategy.CHAIN_OF_THOUGHT,
            examples=[
                {"target_type": "Web应用程序", "input_data": "用户登录模块的源代码和配置文件"}
            ],
        )

        # APK安全分析模板
        self.create_template(
            name="APK安全分析",
            template_type=PromptType.APK_ANALYSIS,
            template_content="""
# Android APK 安全分析

## 分析目标
对Android APK文件进行全面安全分析：

## APK信息
- **包名**: ${package_name}
- **版本**: ${version}
- **大小**: ${size}
- **目标SDK**: ${target_sdk}

## 分析数据
```
${analysis_data}
```

## 分析框架
请按照OWASP MASVS标准进行分析：

### 1. 架构、设计和威胁建模 (MASVS-ARCH)
- 应用架构和设计原则
- 威胁建模和风险评估

### 2. 认证和会话管理 (MASVS-AUTH)
- 身份验证机制
- 会话管理
- 访问控制

### 3. 网络通信 (MASVS-NETWORK)
- 网络安全控制
- TLS配置
- 证书验证

### 4. 数据存储和隐私 (MASVS-STORAGE)
- 敏感数据存储
- 数据保护机制

### 5. 密码学 (MASVS-CRYPTO)
- 加密算法使用
- 密钥管理
- 随机数生成

### 6. 平台交互 (MASVS-PLATFORM)
- 平台API使用
- 权限管理
- 组件安全

### 7. 代码质量和构建设置 (MASVS-CODE)
- 代码质量
- 构建配置
- 混淆和保护

### 8. 抗逆向工程 (MASVS-RESILIENCE)
- 逆向工程保护
- 运行时保护
- 完整性检查

## 输出格式
```json
{
  "app_info": {
    "package_name": "${package_name}",
    "version": "${version}",
    "permissions": ["权限列表"],
    "components": {
      "activities": 10,
      "services": 5,
      "receivers": 3,
      "providers": 2
    }
  },
  "masvs_compliance": {
    "MASVS-ARCH": {"score": 8.5, "findings": [], "recommendations": []},
    "MASVS-AUTH": {"score": 7.0, "findings": [], "recommendations": []},
    "MASVS-NETWORK": {"score": 6.5, "findings": [], "recommendations": []},
    "MASVS-STORAGE": {"score": 7.5, "findings": [], "recommendations": []},
    "MASVS-CRYPTO": {"score": 8.0, "findings": [], "recommendations": []},
    "MASVS-PLATFORM": {"score": 7.8, "findings": [], "recommendations": []},
    "MASVS-CODE": {"score": 8.2, "findings": [], "recommendations": []},
    "MASVS-RESILIENCE": {"score": 5.5, "findings": [], "recommendations": []}
  },
  "security_issues": [
    {
      "id": "APK-001",
      "category": "Data Storage",
      "severity": "high",
      "title": "明文存储敏感数据",
      "description": "应用在SharedPreferences中明文存储用户密码",
      "location": "com.example.UserManager.java:45",
      "impact": "攻击者可以通过设备访问获取用户凭据",
      "remediation": "使用Android Keystore或加密存储敏感数据",
      "masvs_category": "MASVS-STORAGE-1"
    }
  ],
  "risk_summary": {
    "overall_score": 7.2,
    "risk_level": "medium",
    "critical_issues": 0,
    "high_issues": 3,
    "medium_issues": 8,
    "low_issues": 12
  }
}
```
""",
            strategy=OptimizationStrategy.FEW_SHOT,
        )

        # 二进制恶意软件检测模板
        self.create_template(
            name="恶意软件检测",
            template_type=PromptType.MALWARE_DETECTION,
            template_content="""
# 恶意软件检测分析

## 任务描述
对二进制文件进行恶意软件检测和分类分析。

## 文件信息
- **文件类型**: ${file_type}
- **文件大小**: ${file_size}
- **文件哈希**: ${file_hash}

## 静态分析数据
```
${static_analysis}
```

## 动态行为数据
```
${dynamic_behavior}
```

## 检测框架
使用多层检测方法：

### 1. 签名检测
- 已知恶意软件家族特征
- YARA规则匹配
- 哈希匹配

### 2. 启发式检测
- 可疑行为模式
- 异常API调用序列
- 反分析技术

### 3. 机器学习检测
- 基于行为的分类
- 静态特征分析
- 动态行为建模

### 4. 威胁情报匹配
- IoC匹配
- C&C通信模式
- 攻击技术映射

## 分析要求
1. **恶意性判定**: 确定文件是否为恶意软件
2. **家族分类**: 识别恶意软件家族和变种
3. **功能分析**: 分析恶意功能和攻击能力
4. **归因分析**: 尝试确定攻击者归属
5. **处置建议**: 提供检测和防护建议

## 输出格式
```json
{
  "detection_result": {
    "is_malicious": true/false,
    "confidence": 0.95,
    "detection_methods": ["signature", "heuristic", "ml", "threat_intel"],
    "verdict": "malware/greyware/legitimate/unknown"
  },
  "malware_classification": {
    "family": "恶意软件家族",
    "variant": "变种信息",
    "type": "trojan/virus/worm/ransomware/adware/spyware",
    "category": "具体类别",
    "tags": ["tag1", "tag2"]
  },
  "capability_analysis": {
    "persistence": ["注册表", "服务", "启动项"],
    "communication": ["HTTP", "DNS", "P2P"],
    "data_theft": ["键盘记录", "屏幕截图", "文件窃取"],
    "system_impact": ["文件加密", "系统破坏", "资源消耗"],
    "evasion": ["反调试", "虚拟机检测", "沙箱逃逸"]
  },
  "ioc_analysis": {
    "network_indicators": [
      {"type": "domain", "value": "malicious.com", "confidence": 0.9},
      {"type": "ip", "value": "1.2.3.4", "confidence": 0.8}
    ],
    "file_indicators": [
      {"type": "filename", "value": "malware.exe", "confidence": 0.7},
      {"type": "registry", "value": "HKLM\\...", "confidence": 0.9}
    ]
  },
  "threat_intelligence": {
    "campaign": "APT29 Campaign",
    "threat_actor": "Cozy Bear",
    "attribution_confidence": 0.6,
    "related_samples": ["hash1", "hash2"],
    "timeline": "首次发现时间和活跃期"
  },
  "recommendations": {
    "detection_rules": ["YARA规则", "Sigma规则"],
    "network_blocking": ["域名", "IP地址"],
    "endpoint_protection": ["文件路径", "注册表项"],
    "incident_response": ["隔离", "清理", "取证"]
  }
}
```
""",
            strategy=OptimizationStrategy.TREE_OF_THOUGHTS,
        )

        # ===== P0-T4.2: 移动安全专用提示模板 =====

        # MASVS合规检测提示模板
        self.create_template(
            name="MASVS合规检测",
            template_type=PromptType.SECURITY_ANALYSIS,
            template_content="""
# OWASP MASVS 2.1 合规性检测

## 分析目标
对以下Android应用进行MASVS 2.1合规性检测：

## 应用信息
- 包名: ${package_name}
- 版本: ${version}
- 分析数据:
```
${analysis_data}
```

## MASVS检测要求

${thinking_prompt}

### MASVS-STORAGE (数据存储)
1. 检查敏感数据是否使用EncryptedSharedPreferences
2. 验证KeyStore使用是否正确
3. 检查SQLite数据库是否加密
4. 验证日志中是否泄露敏感信息

### MASVS-CRYPTO (密码学)
1. 检查加密算法是否符合标准（AES-256-GCM, RSA-2048+）
2. 验证随机数生成使用SecureRandom
3. 检查密钥派生函数（PBKDF2, Argon2）
4. 验证证书验证是否完整

### MASVS-AUTH (认证)
1. 检查生物识别认证实现
2. 验证会话管理安全性
3. 检查多因素认证支持
4. 验证凭据存储安全

### MASVS-NETWORK (网络)
1. 验证TLS 1.2+强制使用
2. 检查证书固定实现
3. 验证网络安全配置
4. 检查是否禁用明文流量

### MASVS-PLATFORM (平台交互)
1. 检查WebView安全配置
2. 验证Intent过滤器安全
3. 检查深度链接验证
4. 验证权限最小化原则

### MASVS-CODE (代码质量)
1. 检查混淆效果
2. 验证调试符号移除
3. 检查第三方库安全
4. 验证堆栈保护

### MASVS-RESILIENCE (弹性)
1. 检查Root检测实现
2. 验证模拟器检测
3. 检查防篡改机制
4. 验证反调试保护

## 输出格式
```json
{
  "masvs_version": "2.1",
  "compliance_level": "L1/L2/R",
  "overall_score": 85.5,
  "categories": [
    {
      "category": "MASVS-STORAGE",
      "requirements_checked": 10,
      "passed": 8,
      "failed": 2,
      "findings": [
        {
          "requirement_id": "MSTG-STORAGE-1",
          "status": "PASS/FAIL/PARTIAL",
          "severity": "critical/high/medium/low",
          "description": "发现描述",
          "evidence": "代码位置或证据",
          "remediation": "修复建议"
        }
      ]
    }
  ],
  "critical_issues": ["严重问题列表"],
  "recommendations": ["优先修复建议"]
}
```
""",
            description="OWASP MASVS 2.1移动应用安全标准合规检测",
            strategy=OptimizationStrategy.CHAIN_OF_THOUGHT,
        )

        # Play Integrity API分析提示模板
        self.create_template(
            name="Play Integrity分析",
            template_type=PromptType.SECURITY_ANALYSIS,
            template_content="""
# Google Play Integrity API 安全分析

## 分析目标
评估应用的Play Integrity API实现安全性：

## 应用信息
- 包名: ${package_name}
- 代码片段:
```
${code_snippet}
```

${thinking_prompt}

## 检测维度

### 1. 完整性令牌获取
- 检查IntegrityManager API调用
- 验证nonce生成（≥16字节，加密安全随机）
- 检查请求超时处理

### 2. 服务端验证
- 确认令牌发送到服务端验证
- 检查是否仅在客户端验证（严重漏洞）
- 验证使用Google API解密令牌

### 3. 判定结果处理
- 检查deviceRecognitionVerdict处理
- 验证appIntegrity检查
- 检查accountDetails验证
- 验证licensingVerdict

### 4. 绕过风险评估
- 评估Hook攻击风险（Frida/Xposed）
- 检查令牌重放防护
- 验证时间戳验证

## 输出格式
```json
{
  "implementation_quality": "robust/moderate/weak/none",
  "server_side_verification": true/false,
  "bypass_difficulty": "very_hard/hard/moderate/easy",
  "findings": [
    {
      "type": "INTEGRITY_CHECK",
      "issue": "问题描述",
      "severity": "critical/high/medium/low",
      "bypass_technique": "可能的绕过方法",
      "remediation": "修复建议"
    }
  ],
  "verdict_checks": {
    "device_integrity": "checked/not_checked",
    "app_licensing": "checked/not_checked",
    "account_details": "checked/not_checked"
  },
  "risk_score": 0-100,
  "recommendations": ["优先级排序的建议"]
}
```
""",
            description="Google Play Integrity API实现安全性分析",
            strategy=OptimizationStrategy.CHAIN_OF_THOUGHT,
        )

        # Root/越狱检测绕过分析提示模板
        self.create_template(
            name="Root检测绕过分析",
            template_type=PromptType.SECURITY_ANALYSIS,
            template_content="""
# Root/越狱检测机制分析

## 分析目标
评估应用的Root/越狱检测实现及绕过可能性：

## 应用信息
- 平台: ${platform}
- 检测代码:
```
${detection_code}
```

${thinking_prompt}

## Android Root检测方法分析

### 1. 文件系统检查
- 检测路径: /system/app/Superuser.apk, /system/xbin/su, /data/local/xbin/su
- Magisk特征: /dev/random, /proc/self/mounts
- BusyBox检测: /system/xbin/busybox

### 2. 应用包检测
- Root管理器: com.topjohnwu.magisk, eu.chainfire.supersu
- Frida检测: com.saurik.substrate
- Xposed检测: de.robv.android.xposed.installer

### 3. 系统属性检查
- ro.debuggable, ro.secure
- Build.TAGS包含test-keys
- ro.build.selinux

### 4. Native层检测
- /proc/self/maps中的可疑映射
- ptrace自我附加测试
- 系统调用完整性

## iOS越狱检测方法分析

### 1. 文件系统检查
- Cydia路径: /Applications/Cydia.app
- 越狱工具: /private/var/lib/apt, /bin/bash

### 2. 沙箱完整性
- 沙箱逃逸测试
- 写入测试: /private/jailbreak.txt

### 3. 动态库检测
- MobileSubstrate
- libcycript

## 绕过可能性评估

| 检测方法 | 绕过难度 | 绕过工具 |
|---------|---------|---------|
| 文件检测 | 低 | Magisk Hide, RootCloak |
| 包名检测 | 低 | 应用隐藏 |
| Native检测 | 中 | Frida脚本 |
| 系统属性 | 中 | Props修改 |

## 输出格式
```json
{
  "detection_methods": [
    {
      "type": "file_check/package_check/native_check/property_check",
      "description": "检测方法描述",
      "implementation_quality": "strong/moderate/weak",
      "bypass_difficulty": "very_hard/hard/moderate/easy",
      "known_bypasses": ["绕过工具/方法"],
      "code_location": "代码位置"
    }
  ],
  "overall_protection_level": "high/medium/low",
  "recommendations": [
    {
      "priority": "high/medium/low",
      "suggestion": "增强建议",
      "implementation": "实现方式"
    }
  ],
  "bypass_poc": {
    "frida_script": "// Frida绕过脚本示例",
    "success_rate": "预估成功率"
  }
}
```
""",
            description="Root/越狱检测机制及绕过可能性分析",
            strategy=OptimizationStrategy.FEW_SHOT,
            examples=[
                {
                    "platform": "Android",
                    "detection_code": "File suFile = new File('/system/xbin/su'); if(suFile.exists()) { /* root detected */ }",
                }
            ],
        )

        # 移动安全漏洞Chain-of-Thought分析模板
        self.create_template(
            name="移动安全CoT分析",
            template_type=PromptType.VULNERABILITY_DETECTION,
            template_content="""
# 移动应用安全漏洞深度分析

## 分析目标
${target_description}

## 输入数据
```
${input_data}
```

## Chain-of-Thought安全分析

${thinking_prompt}

### 步骤1: 攻击面识别
思考：这个应用暴露了哪些攻击入口点？
- 导出组件（Activity, Service, BroadcastReceiver, ContentProvider）
- 网络接口（API端点，WebSocket）
- 本地存储（SharedPreferences, SQLite, 文件）
- IPC机制（Intent, Binder）

### 步骤2: 数据流追踪
思考：敏感数据如何在应用中流动？
- 用户输入 → 处理 → 存储/传输
- 识别数据清洗点和加密点
- 标记潜在泄露点

### 步骤3: 漏洞模式匹配
思考：代码是否匹配已知漏洞模式？
- SQL注入: rawQuery + 字符串拼接
- 路径遍历: 未验证的文件路径
- 不安全的反序列化: ObjectInputStream
- WebView漏洞: addJavascriptInterface

### 步骤4: 上下文风险评估
思考：发现的问题在当前上下文中的实际风险？
- 攻击前置条件
- 利用复杂度
- 业务影响程度

### 步骤5: 利用链构建
思考：多个漏洞是否可以链接形成更严重的攻击？
- 漏洞组合可能性
- 权限提升路径
- 数据窃取完整链

## 输出格式
```json
{
  "analysis_steps": [
    {
      "step": "攻击面识别",
      "reasoning": "详细推理过程",
      "findings": ["发现1", "发现2"]
    }
  ],
  "vulnerabilities": [
    {
      "id": "VULN-001",
      "type": "漏洞类型",
      "severity": "critical/high/medium/low",
      "confidence": 0.95,
      "description": "详细描述",
      "reasoning_chain": "发现这个漏洞的推理链",
      "exploitation_steps": ["步骤1", "步骤2"],
      "impact": "影响描述",
      "remediation": "修复建议",
      "cwe_id": "CWE-XXX"
    }
  ],
  "attack_chains": [
    {
      "name": "攻击链名称",
      "steps": ["利用漏洞A", "提升权限", "窃取数据"],
      "severity": "critical",
      "likelihood": "high/medium/low"
    }
  ],
  "overall_risk": "critical/high/medium/low",
  "priority_fixes": ["首要修复项"]
}
```
""",
            description="使用Chain-of-Thought方法进行深度移动安全分析",
            strategy=OptimizationStrategy.CHAIN_OF_THOUGHT,
        )

        # Few-shot漏洞检测模板
        self.create_template(
            name="Few-shot漏洞检测",
            template_type=PromptType.VULNERABILITY_DETECTION,
            template_content="""
# Few-shot移动应用漏洞检测

## 分析目标
检测以下代码中的安全漏洞：

```
${code_to_analyze}
```

${examples}

## 你的任务
基于以上示例，分析目标代码并识别安全漏洞。

## 输出格式
```json
{
  "vulnerabilities": [
    {
      "type": "漏洞类型",
      "severity": "critical/high/medium/low",
      "confidence": 0.0-1.0,
      "line_number": "行号或范围",
      "vulnerable_code": "有问题的代码片段",
      "description": "漏洞描述",
      "exploitation": "如何利用",
      "fix": "修复代码示例"
    }
  ],
  "safe_patterns": ["代码中的安全实践"],
  "overall_security_score": 0-100
}
```
""",
            description="基于示例学习的漏洞检测",
            strategy=OptimizationStrategy.FEW_SHOT,
            examples=[
                {
                    "input": """
// 示例1: SQL注入漏洞
String query = "SELECT * FROM users WHERE id = " + userId;
Cursor cursor = db.rawQuery(query, null);
""",
                    "output": """
{
  "type": "SQL_INJECTION",
  "severity": "critical",
  "confidence": 0.95,
  "description": "字符串拼接构建SQL查询，易受SQL注入攻击",
  "fix": "使用参数化查询: db.rawQuery('SELECT * FROM users WHERE id = ?', new String[]{userId})"
}
""",
                },
                {
                    "input": """
// 示例2: 不安全的SharedPreferences存储
SharedPreferences prefs = getSharedPreferences("config", MODE_WORLD_READABLE);
prefs.edit().putString("token", authToken).apply();
""",
                    "output": """
{
  "type": "INSECURE_STORAGE",
  "severity": "high",
  "confidence": 0.90,
  "description": "使用MODE_WORLD_READABLE存储敏感令牌，其他应用可读取",
  "fix": "使用EncryptedSharedPreferences并设置MODE_PRIVATE"
}
""",
                },
                {
                    "input": """
// 示例3: 硬编码密钥
private static final String API_KEY = "sk-live-abcd1234efgh5678";
""",
                    "output": """
{
  "type": "HARDCODED_SECRETS",
  "severity": "critical",
  "confidence": 0.98,
  "description": "API密钥硬编码在源代码中，逆向工程可轻易提取",
  "fix": "使用Android Keystore或服务端下发密钥"
}
""",
                },
            ],
        )

        logger.info("已注册内置提示模板")


# 全局实例
_global_prompt_manager = None


def get_prompt_manager() -> EnhancedPromptManager:
    """获取全局提示管理器实例"""
    global _global_prompt_manager
    if _global_prompt_manager is None:
        _global_prompt_manager = EnhancedPromptManager()
    return _global_prompt_manager


def render_prompt(template_id: str, context: Dict[str, Any], use_ab_test: str = None) -> str:
    """便捷函数：渲染提示"""
    manager = get_prompt_manager()
    rendered, _ = manager.render_prompt(template_id, context, use_ab_test)
    return rendered


if __name__ == "__main__":
    """模块测试"""
    import tempfile

    # 使用临时目录进行测试
    with tempfile.TemporaryDirectory() as temp_dir:
        # 初始化管理器
        manager = EnhancedPromptManager(temp_dir)

        # 列出模板
        templates = manager.list_templates()
        print(f"可用模板数量: {len(templates)}")

        # 测试渲染
        if templates:
            template_id = templates[0]["id"]
            context = {"target_type": "Web应用", "input_data": "登录表单的HTML和JavaScript代码"}

            try:
                rendered, _ = manager.render_prompt(template_id, context)
                print(f"渲染成功，长度: {len(rendered)} 字符")
            except Exception as e:
                print(f"渲染失败: {e}")

        print("测试完成")
