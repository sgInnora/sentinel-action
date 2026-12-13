#!/usr/bin/env python3
"""
函数相似度比较模块

提供算法和工具用于二进制函数的相似度分析，支持多种特征提取和比较算法。
"""

from .function_similarity_analyzer import (
    FeatureType,
    FunctionInfo,
    FunctionSimilarityAnalyzer,
    FunctionSimilarityResult,
    SimilarityAlgorithm,
)


__all__ = [
    "FunctionSimilarityAnalyzer",
    "FunctionInfo",
    "FunctionSimilarityResult",
    "SimilarityAlgorithm",
    "FeatureType",
]
