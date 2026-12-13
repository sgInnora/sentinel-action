"""
AI 结果评估系统
------------

评估和验证 AI 生成结果的质量、准确性和一致性。
"""

from .benchmark_runner import (
    BenchmarkDomain,
    BenchmarkResult,
    BenchmarkRunner,
    BenchmarkSuite,
    BenchmarkSuiteResult,
    BenchmarkTest,
    PromptTemplate,
    PromptVersion,
)
from .evaluation_framework import EvaluationCriterion, EvaluationMetric, EvaluationResult
