#!/usr/bin/env python3
"""
AI Benchmark Runner and Prompt Optimization Pipeline
----------------------------------------------------

提供基准测试框架用于评估AI模型准确率、性能和Prompt优化。
支持多模型对比、基准测试套件定义、结果持久化和对比报告生成。
"""

import json
import logging
import os
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np


# Configure logging
logger = logging.getLogger(__name__)


class PromptVersion(Enum):
    """Prompt版本枚举"""

    V1 = "v1"  # 基础版本
    V2 = "v2"  # 优化版本1
    V3 = "v3"  # 优化版本2
    CUSTOM = "custom"  # 自定义版本


class BenchmarkDomain(Enum):
    """基准测试域"""

    APK_ANALYSIS = "apk_analysis"  # APK分析
    VULNERABILITY_DETECTION = "vulnerability_detection"  # 漏洞检测
    CODE_AUDIT = "code_audit"  # 代码审计
    MALWARE_CLASSIFICATION = "malware_classification"  # 恶意软件分类
    BINARY_ANALYSIS = "binary_analysis"  # 二进制分析
    CUSTOM = "custom"  # 自定义域


@dataclass
class PromptTemplate:
    """Prompt模板定义"""

    version: str
    domain: str
    template: str  # 模板文本，支持{变量}替换
    description: str = ""
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())

    def substitute(self, **variables: Any) -> str:
        """用给定变量替换模板中的占位符"""
        try:
            return self.template.format(**variables)
        except KeyError as e:
            logger.error(f"缺少模板变量: {e}")
            raise ValueError(f"Prompt模板缺少必要变量: {e}")

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)


@dataclass
class BenchmarkTest:
    """单个基准测试"""

    test_id: str
    domain: str
    input_data: Dict[str, Any]  # 测试输入
    expected_output: Any  # 期望输出
    description: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)


@dataclass
class BenchmarkResult:
    """单个基准测试结果"""

    test_id: str
    model_name: str
    prompt_version: str
    execution_time: float  # 执行时间（秒）
    accuracy: float  # 准确率 (0-1)
    precision: float  # 精确率 (0-1)
    recall: float  # 召回率 (0-1)
    f1_score: float  # F1分数 (0-1)
    output: Any  # 模型输出
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return asdict(self)


@dataclass
class BenchmarkSuiteResult:
    """基准测试套件结果"""

    suite_id: str
    domain: str
    model_results: Dict[str, List[BenchmarkResult]]  # {model_name: [results]}
    aggregated_metrics: Dict[str, Dict[str, float]] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "suite_id": self.suite_id,
            "domain": self.domain,
            "model_results": {
                model: [r.to_dict() for r in results]
                for model, results in self.model_results.items()
            },
            "aggregated_metrics": self.aggregated_metrics,
            "timestamp": self.timestamp,
        }


class BenchmarkSuite:
    """基准测试套件 - 定义一组相关的基准测试"""

    def __init__(self, suite_id: str, domain: BenchmarkDomain, description: str = "") -> None:
        """
        初始化基准测试套件

        Args:
            suite_id: 套件标识符
            domain: 测试域
            description: 套件描述
        """
        self.suite_id = suite_id
        self.domain = domain
        self.description = description
        self.tests: List[BenchmarkTest] = []
        self.created_at = datetime.now().isoformat()

    def add_test(self, test: BenchmarkTest) -> None:
        """添加基准测试"""
        self.tests.append(test)
        logger.debug(f"Added test {test.test_id} to suite {self.suite_id}")

    def add_tests(self, tests: List[BenchmarkTest]) -> None:
        """添加多个基准测试"""
        self.tests.extend(tests)
        logger.debug(f"Added {len(tests)} tests to suite {self.suite_id}")

    def get_tests(self) -> List[BenchmarkTest]:
        """获取所有测试"""
        return self.tests

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "suite_id": self.suite_id,
            "domain": self.domain.value,
            "description": self.description,
            "test_count": len(self.tests),
            "tests": [t.to_dict() for t in self.tests],
            "created_at": self.created_at,
        }


class BenchmarkRunner:
    """基准测试运行器 - 执行基准测试并评估模型性能"""

    def __init__(self, data_dir: str = None, results_dir: str = None) -> None:
        """
        初始化基准测试运行器

        Args:
            data_dir: 数据存储目录
            results_dir: 结果存储目录
        """
        self.data_dir = data_dir or os.path.join(os.getenv("DATA_DIR", "data"), "benchmark")

        self.results_dir = results_dir or os.path.join(self.data_dir, "results")

        # 创建必要的目录
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(self.results_dir, exist_ok=True)

        # Prompt模板管理
        self.prompt_templates: Dict[str, PromptTemplate] = {}

        # 基准测试套件
        self.benchmark_suites: Dict[str, BenchmarkSuite] = {}

        # 结果缓存
        self.results_cache: Dict[str, BenchmarkSuiteResult] = {}

        logger.info(f"BenchmarkRunner initialized with results_dir: {self.results_dir}")

    # ============ Prompt模板管理 ============

    def register_prompt_template(self, template: PromptTemplate) -> None:
        """注册Prompt模板"""
        template_key = f"{template.domain}:{template.version}"
        self.prompt_templates[template_key] = template
        logger.info(f"Registered prompt template: {template_key}")

    def register_prompt_templates(self, templates: List[PromptTemplate]) -> None:
        """注册多个Prompt模板"""
        for template in templates:
            self.register_prompt_template(template)

    def get_prompt_template(self, domain: str, version: str) -> Optional[PromptTemplate]:
        """获取指定的Prompt模板"""
        template_key = f"{domain}:{version}"
        return self.prompt_templates.get(template_key)

    def list_templates(self, domain: Optional[str] = None) -> List[PromptTemplate]:
        """列出所有或指定域的Prompt模板"""
        templates = []
        for key, template in self.prompt_templates.items():
            if domain is None or template.domain == domain:
                templates.append(template)
        return templates

    # ============ 基准测试套件管理 ============

    def register_suite(self, suite: BenchmarkSuite) -> None:
        """注册基准测试套件"""
        self.benchmark_suites[suite.suite_id] = suite
        logger.info(f"Registered benchmark suite: {suite.suite_id} with {len(suite.tests)} tests")

    def get_suite(self, suite_id: str) -> Optional[BenchmarkSuite]:
        """获取指定的基准测试套件"""
        return self.benchmark_suites.get(suite_id)

    def list_suites(self) -> List[BenchmarkSuite]:
        """列出所有基准测试套件"""
        return list(self.benchmark_suites.values())

    # ============ 基准测试执行 ============

    def run_suite(
        self,
        suite: BenchmarkSuite,
        model_callables: Dict[str, Callable],
        prompt_versions: Optional[List[str]] = None,
        timeout: Optional[float] = None,
    ) -> BenchmarkSuiteResult:
        """
        运行基准测试套件

        Args:
            suite: 基准测试套件
            model_callables: 模型调用函数 {model_name: callable}
            prompt_versions: 要测试的Prompt版本列表
            timeout: 单个测试的超时时间（秒）

        Returns:
            基准测试套件结果
        """
        if not prompt_versions:
            prompt_versions = ["v1"]

        suite_result = BenchmarkSuiteResult(
            suite_id=suite.suite_id, domain=suite.domain.value, model_results={}
        )

        # 为每个模型运行测试
        for model_name, model_callable in model_callables.items():
            logger.info(f"Running suite {suite.suite_id} with model {model_name}")

            results = []
            for test in suite.tests:
                for prompt_version in prompt_versions:
                    result = self._run_test(
                        test=test,
                        model_name=model_name,
                        model_callable=model_callable,
                        prompt_version=prompt_version,
                        domain=suite.domain.value,
                        timeout=timeout,
                    )
                    results.append(result)

            suite_result.model_results[model_name] = results

        # 计算聚合指标
        suite_result.aggregated_metrics = self._calculate_aggregated_metrics(
            suite_result.model_results
        )

        # 缓存结果
        self.results_cache[suite.suite_id] = suite_result

        # 保存结果到文件
        self._save_results(suite_result)

        return suite_result

    def _run_test(
        self,
        test: BenchmarkTest,
        model_name: str,
        model_callable: Callable,
        prompt_version: str,
        domain: str,
        timeout: Optional[float] = None,
    ) -> BenchmarkResult:
        """执行单个基准测试"""
        start_time = time.time()

        try:
            # 获取Prompt模板
            template = self.get_prompt_template(domain, prompt_version)

            # 准备输入
            model_input = test.input_data.copy()

            # 如果有模板，进行替换
            if template:
                prompt_text = template.substitute(**model_input)
                model_input["prompt"] = prompt_text

            # 调用模型
            output = model_callable(model_input)

            # 计算执行时间
            execution_time = time.time() - start_time

            # 评估结果
            accuracy, precision, recall, f1 = self._evaluate_output(output, test.expected_output)

            result = BenchmarkResult(
                test_id=test.test_id,
                model_name=model_name,
                prompt_version=prompt_version,
                execution_time=execution_time,
                accuracy=accuracy,
                precision=precision,
                recall=recall,
                f1_score=f1,
                output=output,
                metadata={"domain": domain, "test_description": test.description},
            )

            logger.debug(
                f"Test {test.test_id} completed - "
                f"accuracy={accuracy:.3f}, time={execution_time:.3f}s"
            )

            return result

        except Exception as e:
            logger.error(f"Failed to run test {test.test_id}: {e}")

            # 返回失败的结果
            return BenchmarkResult(
                test_id=test.test_id,
                model_name=model_name,
                prompt_version=prompt_version,
                execution_time=time.time() - start_time,
                accuracy=0.0,
                precision=0.0,
                recall=0.0,
                f1_score=0.0,
                output=None,
                metadata={"error": str(e), "domain": domain},
            )

    def _evaluate_output(
        self, output: Any, expected_output: Any
    ) -> Tuple[float, float, float, float]:
        """
        评估模型输出

        计算准确率、精确率、召回率和F1分数。

        Args:
            output: 模型输出
            expected_output: 期望输出

        Returns:
            (accuracy, precision, recall, f1_score)
        """
        if output is None or expected_output is None:
            return 0.0, 0.0, 0.0, 0.0

        # 处理不同类型的输出
        if isinstance(output, str) and isinstance(expected_output, str):
            # 文本比较
            return self._evaluate_text_output(output, expected_output)

        if isinstance(output, dict) and isinstance(expected_output, dict):
            # 字典比较
            return self._evaluate_dict_output(output, expected_output)

        if isinstance(output, list) and isinstance(expected_output, list):
            # 列表比较
            return self._evaluate_list_output(output, expected_output)

        # 直接比较
        accuracy = 1.0 if output == expected_output else 0.0
        return accuracy, accuracy, accuracy, accuracy

    def _evaluate_text_output(
        self, output: str, expected: str
    ) -> Tuple[float, float, float, float]:
        """评估文本输出"""
        # 计算文本相似度（使用词级别的Jaccard相似度）
        output_words = set(output.lower().split())
        expected_words = set(expected.lower().split())

        if not output_words or not expected_words:
            accuracy = 1.0 if output == expected else 0.0
            return accuracy, accuracy, accuracy, accuracy

        # Jaccard相似度作为准确率
        intersection = len(output_words & expected_words)
        union = len(output_words | expected_words)
        accuracy = intersection / union if union > 0 else 0.0

        # 精确率：输出中正确的词的比例
        precision = intersection / len(output_words) if output_words else 0.0

        # 召回率：期望中被找到的词的比例
        recall = intersection / len(expected_words) if expected_words else 0.0

        # F1分数
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

        return accuracy, precision, recall, f1

    def _evaluate_dict_output(
        self, output: dict, expected: dict
    ) -> Tuple[float, float, float, float]:
        """评估字典输出"""
        # 计算关键字段匹配率
        expected_keys = set(expected.keys())
        output_keys = set(output.keys())

        # 计算关键字匹配
        matched_keys = expected_keys & output_keys
        precision = len(matched_keys) / len(output_keys) if output_keys else 0.0
        recall = len(matched_keys) / len(expected_keys) if expected_keys else 0.0
        accuracy = (
            (len(matched_keys) / len(expected_keys | output_keys))
            if (expected_keys | output_keys)
            else 1.0
        )

        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

        return accuracy, precision, recall, f1

    def _evaluate_list_output(
        self, output: list, expected: list
    ) -> Tuple[float, float, float, float]:
        """评估列表输出"""
        # 计算列表相似度
        if not output or not expected:
            accuracy = 1.0 if len(output) == len(expected) else 0.0
            return accuracy, accuracy, accuracy, accuracy

        # 计算有序匹配
        matches = sum(1 for o, e in zip(output, expected) if o == e)
        precision = matches / len(output) if output else 0.0
        recall = matches / len(expected) if expected else 0.0
        accuracy = matches / max(len(output), len(expected))

        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

        return accuracy, precision, recall, f1

    def _calculate_aggregated_metrics(
        self, model_results: Dict[str, List[BenchmarkResult]]
    ) -> Dict[str, Dict[str, float]]:
        """计算聚合指标"""
        aggregated = {}

        for model_name, results in model_results.items():
            if not results:
                continue

            # 提取指标
            accuracies = [r.accuracy for r in results]
            precisions = [r.precision for r in results]
            recalls = [r.recall for r in results]
            f1_scores = [r.f1_score for r in results]
            execution_times = [r.execution_time for r in results]

            # 计算聚合统计
            aggregated[model_name] = {
                "accuracy_mean": np.mean(accuracies),
                "accuracy_std": np.std(accuracies),
                "precision_mean": np.mean(precisions),
                "precision_std": np.std(precisions),
                "recall_mean": np.mean(recalls),
                "recall_std": np.std(recalls),
                "f1_mean": np.mean(f1_scores),
                "f1_std": np.std(f1_scores),
                "execution_time_mean": np.mean(execution_times),
                "execution_time_total": np.sum(execution_times),
                "test_count": len(results),
                "pass_rate": sum(1 for r in results if r.accuracy > 0.5) / len(results),
            }

        return aggregated

    # ============ 结果导出和对比 ============

    def _save_results(self, suite_result: BenchmarkSuiteResult) -> None:
        """保存基准测试结果到文件"""
        try:
            # 生成文件名
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"benchmark_{suite_result.suite_id}_{timestamp}.json"
            filepath = os.path.join(self.results_dir, filename)

            # 保存为JSON
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(suite_result.to_dict(), f, indent=2, ensure_ascii=False)

            logger.info(f"Saved benchmark results to {filepath}")

        except Exception as e:
            logger.error(f"Failed to save benchmark results: {e}")

    def export_results(
        self, suite_id: str, output_file: Optional[str] = None, format: str = "json"
    ) -> str:
        """
        导出基准测试结果

        Args:
            suite_id: 基准测试套件ID
            output_file: 输出文件路径
            format: 导出格式 (json或csv)

        Returns:
            导出文件的路径
        """
        result = self.results_cache.get(suite_id)

        if not result:
            logger.error(f"No results found for suite {suite_id}")
            return ""

        # 生成默认文件名
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = os.path.join(self.results_dir, f"export_{suite_id}_{timestamp}.{format}")

        try:
            if format == "json":
                with open(output_file, "w", encoding="utf-8") as f:
                    json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)

            elif format == "csv":
                self._export_to_csv(result, output_file)

            logger.info(f"Exported benchmark results to {output_file}")
            return output_file

        except Exception as e:
            logger.error(f"Failed to export benchmark results: {e}")
            return ""

    def _export_to_csv(self, result: BenchmarkSuiteResult, filepath: str) -> None:
        """导出结果为CSV格式"""
        import csv

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = None

            for model_name, results in result.model_results.items():
                for benchmark_result in results:
                    row = {
                        "model": benchmark_result.model_name,
                        "test_id": benchmark_result.test_id,
                        "prompt_version": benchmark_result.prompt_version,
                        "accuracy": benchmark_result.accuracy,
                        "precision": benchmark_result.precision,
                        "recall": benchmark_result.recall,
                        "f1_score": benchmark_result.f1_score,
                        "execution_time": benchmark_result.execution_time,
                        "timestamp": benchmark_result.timestamp,
                    }

                    if writer is None:
                        writer = csv.DictWriter(f, fieldnames=row.keys())
                        writer.writeheader()

                    writer.writerow(row)

    def generate_comparison_report(
        self, suite_ids: List[str], output_file: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        生成对比报告

        Args:
            suite_ids: 要对比的基准测试套件ID列表
            output_file: 输出文件路径

        Returns:
            对比报告字典
        """
        report = {"timestamp": datetime.now().isoformat(), "suite_ids": suite_ids, "suites": {}}

        for suite_id in suite_ids:
            result = self.results_cache.get(suite_id)
            if result:
                report["suites"][suite_id] = {
                    "domain": result.domain,
                    "metrics": result.aggregated_metrics,
                }

        # 生成对比分析
        if len(report["suites"]) > 1:
            report["comparison"] = self._analyze_comparison(report["suites"])

        # 保存报告
        if output_file:
            try:
                with open(output_file, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2, ensure_ascii=False)
                logger.info(f"Saved comparison report to {output_file}")
            except Exception as e:
                logger.error(f"Failed to save comparison report: {e}")

        return report

    def _analyze_comparison(self, suites: Dict[str, Dict]) -> Dict[str, Any]:
        """分析不同套件之间的对比"""
        analysis = {}

        # 收集所有模型
        all_models = set()
        for suite_data in suites.values():
            all_models.update(suite_data["metrics"].keys())

        # 为每个模型进行对比
        for model in all_models:
            model_comparison = {}

            for suite_id, suite_data in suites.items():
                if model in suite_data["metrics"]:
                    model_comparison[suite_id] = suite_data["metrics"][model]

            if model_comparison:
                analysis[model] = model_comparison

        return analysis

    # ============ 统计和分析 ============

    def get_statistics(self, suite_id: str) -> Dict[str, Any]:
        """获取基准测试统计信息"""
        result = self.results_cache.get(suite_id)

        if not result:
            return {"error": f"No results found for suite {suite_id}"}

        return {
            "suite_id": suite_id,
            "domain": result.domain,
            "timestamp": result.timestamp,
            "models": list(result.model_results.keys()),
            "aggregated_metrics": result.aggregated_metrics,
        }

    def get_best_model(self, suite_id: str, metric: str = "f1_mean") -> Optional[Tuple[str, float]]:
        """
        获取最佳模型

        Args:
            suite_id: 基准测试套件ID
            metric: 用于排名的指标名称

        Returns:
            (模型名称, 指标值) 或 None
        """
        result = self.results_cache.get(suite_id)

        if not result or not result.aggregated_metrics:
            return None

        # 找到具有最高指标值的模型
        best_model = None
        best_score = -1

        for model, metrics in result.aggregated_metrics.items():
            if metric in metrics:
                score = metrics[metric]
                if score > best_score:
                    best_score = score
                    best_model = model

        return (best_model, best_score) if best_model else None

    def list_results(self) -> List[str]:
        """列出所有缓存的结果"""
        return list(self.results_cache.keys())
