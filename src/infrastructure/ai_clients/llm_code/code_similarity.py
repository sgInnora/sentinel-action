#!/usr/bin/env python3

"""
代码相似性分析器
================

基于多种算法和AI的智能代码相似性分析，提供：
- 多层次相似性检测（语法、语义、结构）
- AI驱动的代码嵌入和相似性计算
- 代码克隆检测和分类
- 跨语言代码相似性分析
- 大规模代码库相似性搜索
"""

import ast
import asyncio
import difflib
import hashlib
import json
import logging
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


try:
    import numpy as np

    NUMPY_AVAILABLE = True
except ImportError:
    NUMPY_AVAILABLE = False
    logging.warning("numpy未安装，将使用基础数学计算")

from .code_llm_manager import CodeLanguage, CodeLLMManager, ModelType


logger = logging.getLogger(__name__)


class SimilarityType(Enum):
    """相似性类型"""

    SYNTACTIC = "syntactic"  # 语法相似性
    SEMANTIC = "semantic"  # 语义相似性
    STRUCTURAL = "structural"  # 结构相似性
    LEXICAL = "lexical"  # 词汇相似性
    AI_EMBEDDING = "ai_embedding"  # AI嵌入相似性
    COMBINED = "combined"  # 综合相似性


class CloneType(Enum):
    """代码克隆类型"""

    TYPE1 = "type1"  # 精确克隆（除了空白和注释）
    TYPE2 = "type2"  # 参数化克隆（标识符、字面量不同）
    TYPE3 = "type3"  # 近似克隆（语句增删）
    TYPE4 = "type4"  # 语义克隆（不同实现相同功能）


class SimilarityAlgorithm(Enum):
    """相似性算法"""

    EDIT_DISTANCE = "edit_distance"
    JACCARD = "jaccard"
    COSINE = "cosine"
    AST_DIFF = "ast_diff"
    TOKEN_SEQUENCE = "token_sequence"
    NGRAM = "ngram"
    AI_EMBEDDING = "ai_embedding"
    COMBINED = "combined"


@dataclass
class CodeFeatures:
    """代码特征"""

    tokens: List[str]
    ast_nodes: List[str]
    function_signatures: List[str]
    control_flow_patterns: List[str]
    api_calls: List[str]
    variable_names: Set[str]
    literals: List[str]
    code_metrics: Dict[str, float]
    language: CodeLanguage


@dataclass
class SimilarityResult:
    """相似性分析结果"""

    code1_id: str
    code2_id: str
    similarity_score: float
    similarity_type: SimilarityType
    algorithm_used: SimilarityAlgorithm
    clone_type: Optional[CloneType]
    confidence: float
    processing_time: float
    detailed_scores: Dict[str, float] = field(default_factory=dict)
    explanation: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CodeClone:
    """代码克隆"""

    clone_id: str
    clone_type: CloneType
    similarity_score: float
    code_fragments: List[Dict[str, Any]]
    explanation: str
    detection_algorithm: str
    confidence: float


class CodeSimilarityAnalyzer:
    """代码相似性分析器"""

    def __init__(self, llm_manager: Optional[CodeLLMManager] = None) -> None:
        """初始化代码相似性分析器

        Args:
            llm_manager: LLM管理器实例
        """
        self.llm_manager = llm_manager or CodeLLMManager()

        # 特征提取器
        self.feature_extractors = {
            CodeLanguage.PYTHON: self._extract_python_features,
            CodeLanguage.JAVA: self._extract_java_features,
            CodeLanguage.C: self._extract_c_features,
            CodeLanguage.CPP: self._extract_cpp_features,
            CodeLanguage.JAVASCRIPT: self._extract_javascript_features,
        }

        # 相似性算法
        self.similarity_algorithms = {
            SimilarityAlgorithm.EDIT_DISTANCE: self._edit_distance_similarity,
            SimilarityAlgorithm.JACCARD: self._jaccard_similarity,
            SimilarityAlgorithm.COSINE: self._cosine_similarity,
            SimilarityAlgorithm.AST_DIFF: self._ast_diff_similarity,
            SimilarityAlgorithm.TOKEN_SEQUENCE: self._token_sequence_similarity,
            SimilarityAlgorithm.NGRAM: self._ngram_similarity,
            SimilarityAlgorithm.AI_EMBEDDING: self._ai_embedding_similarity,
        }

        # 缓存机制
        self.feature_cache: Dict[str, CodeFeatures] = {}
        self.embedding_cache: Dict[str, List[float]] = {}

        # 统计信息
        self.statistics = {
            "total_comparisons": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "algorithm_usage": {},
            "average_processing_time": 0.0,
            "similarity_distribution": {},
        }

        logger.info("代码相似性分析器初始化完成")

    def _generate_code_id(self, code: str) -> str:
        """生成代码唯一标识"""
        return hashlib.md5(code.encode("utf-8")).hexdigest()  # nosec B324

    async def analyze_similarity(
        self,
        code1: str,
        code2: str,
        language1: CodeLanguage,
        language2: CodeLanguage,
        algorithm: SimilarityAlgorithm = SimilarityAlgorithm.COMBINED,
    ) -> SimilarityResult:
        """分析两个代码片段的相似性

        Args:
            code1: 第一个代码片段
            code2: 第二个代码片段
            language1: 第一个代码的语言
            language2: 第二个代码的语言
            algorithm: 使用的相似性算法

        Returns:
            相似性分析结果
        """
        start_time = time.time()

        try:
            # 生成代码ID
            code1_id = self._generate_code_id(code1)
            code2_id = self._generate_code_id(code2)

            # 提取特征
            features1 = await self._get_or_extract_features(code1, language1, code1_id)
            features2 = await self._get_or_extract_features(code2, language2, code2_id)

            # 计算相似性
            if algorithm == SimilarityAlgorithm.COMBINED:
                similarity_score, detailed_scores = await self._combined_similarity_analysis(
                    features1, features2, code1, code2
                )
                algorithm_used = SimilarityAlgorithm.COMBINED
            else:
                similarity_func = self.similarity_algorithms[algorithm]
                similarity_score = await similarity_func(features1, features2, code1, code2)
                detailed_scores = {algorithm.value: similarity_score}
                algorithm_used = algorithm

            # 检测克隆类型
            clone_type = await self._detect_clone_type(features1, features2, similarity_score)

            # 生成解释
            explanation = await self._generate_similarity_explanation(
                features1, features2, similarity_score, clone_type
            )

            # 计算置信度
            confidence = await self._calculate_confidence(
                similarity_score, features1, features2, algorithm_used
            )

            processing_time = time.time() - start_time

            # 创建结果
            result = SimilarityResult(
                code1_id=code1_id,
                code2_id=code2_id,
                similarity_score=similarity_score,
                similarity_type=self._determine_similarity_type(detailed_scores),
                algorithm_used=algorithm_used,
                clone_type=clone_type,
                confidence=confidence,
                processing_time=processing_time,
                detailed_scores=detailed_scores,
                explanation=explanation,
                metadata={
                    "language1": language1.value,
                    "language2": language2.value,
                    "code1_length": len(code1),
                    "code2_length": len(code2),
                    "cross_language": language1 != language2,
                },
            )

            # 更新统计
            self._update_statistics(result)

            logger.info(
                f"代码相似性分析完成，相似度: {similarity_score:.3f}，耗时: {processing_time:.3f}s"
            )

            return result

        except Exception as e:
            logger.error(f"代码相似性分析失败: {e}")
            # 返回失败结果
            return SimilarityResult(
                code1_id=self._generate_code_id(code1),
                code2_id=self._generate_code_id(code2),
                similarity_score=0.0,
                similarity_type=SimilarityType.SYNTACTIC,
                algorithm_used=algorithm,
                clone_type=None,
                confidence=0.0,
                processing_time=time.time() - start_time,
                explanation=f"分析失败: {e}",
            )

    async def _get_or_extract_features(
        self, code: str, language: CodeLanguage, code_id: str
    ) -> CodeFeatures:
        """获取或提取代码特征（带缓存）"""
        if code_id in self.feature_cache:
            self.statistics["cache_hits"] += 1
            return self.feature_cache[code_id]

        self.statistics["cache_misses"] += 1

        # 提取特征
        extractor = self.feature_extractors.get(language, self._extract_generic_features)
        features = await extractor(code, language)

        # 缓存特征
        self.feature_cache[code_id] = features

        return features

    async def _extract_python_features(self, code: str, language: CodeLanguage) -> CodeFeatures:
        """提取Python代码特征"""
        try:
            # 解析AST
            tree = ast.parse(code)

            # 提取AST节点
            ast_nodes = []
            for node in ast.walk(tree):
                ast_nodes.append(type(node).__name__)

            # 提取函数签名
            function_signatures = []
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    args = [arg.arg for arg in node.args.args]
                    signature = f"{node.name}({', '.join(args)})"
                    function_signatures.append(signature)

            # 提取API调用
            api_calls = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Attribute):
                        api_calls.append(f"{ast.dump(node.func.value)}.{node.func.attr}")
                    elif isinstance(node.func, ast.Name):
                        api_calls.append(node.func.id)

            # 提取变量名
            variable_names = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Name):
                    variable_names.add(node.id)

            # 提取字面量
            literals = []
            for node in ast.walk(tree):
                if isinstance(node, (ast.Str, ast.Num, ast.Constant)):
                    if hasattr(node, "value"):
                        literals.append(str(node.value))
                    elif hasattr(node, "s"):
                        literals.append(node.s)
                    elif hasattr(node, "n"):
                        literals.append(str(node.n))

        except SyntaxError:
            # 如果AST解析失败，使用基础特征提取
            return await self._extract_generic_features(code, language)

        # 词法分析
        tokens = self._tokenize_code(code, language)

        # 控制流模式
        control_flow_patterns = self._extract_control_flow_patterns(code)

        # 代码指标
        code_metrics = self._calculate_code_metrics(code, ast_nodes)

        return CodeFeatures(
            tokens=tokens,
            ast_nodes=ast_nodes,
            function_signatures=function_signatures,
            control_flow_patterns=control_flow_patterns,
            api_calls=api_calls,
            variable_names=variable_names,
            literals=literals,
            code_metrics=code_metrics,
            language=language,
        )

    async def _extract_generic_features(self, code: str, language: CodeLanguage) -> CodeFeatures:
        """提取通用代码特征"""
        # 词法分析
        tokens = self._tokenize_code(code, language)

        # 基础函数签名提取
        function_signatures = self._extract_basic_function_signatures(code, language)

        # 控制流模式
        control_flow_patterns = self._extract_control_flow_patterns(code)

        # API调用模式
        api_calls = self._extract_basic_api_calls(code, language)

        # 变量名提取
        variable_names = set(re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b", code))

        # 字面量提取
        literals = re.findall(r'"[^"]*"|\'[^\']*\'|\b\d+\b', code)

        # 代码指标
        code_metrics = self._calculate_basic_code_metrics(code)

        return CodeFeatures(
            tokens=tokens,
            ast_nodes=[],  # 无法提取AST节点
            function_signatures=function_signatures,
            control_flow_patterns=control_flow_patterns,
            api_calls=api_calls,
            variable_names=variable_names,
            literals=literals,
            code_metrics=code_metrics,
            language=language,
        )

    async def _extract_java_features(self, code: str, language: CodeLanguage) -> CodeFeatures:
        """提取Java代码特征"""
        # Java特定的特征提取
        return await self._extract_generic_features(code, language)

    async def _extract_c_features(self, code: str, language: CodeLanguage) -> CodeFeatures:
        """提取C代码特征"""
        return await self._extract_generic_features(code, language)

    async def _extract_cpp_features(self, code: str, language: CodeLanguage) -> CodeFeatures:
        """提取C++代码特征"""
        return await self._extract_generic_features(code, language)

    async def _extract_javascript_features(self, code: str, language: CodeLanguage) -> CodeFeatures:
        """提取JavaScript代码特征"""
        return await self._extract_generic_features(code, language)

    def _tokenize_code(self, code: str, language: CodeLanguage) -> List[str]:
        """代码词法分析"""
        # 移除注释和字符串字面量
        cleaned_code = re.sub(r"#.*$", "", code, flags=re.MULTILINE)  # Python注释
        cleaned_code = re.sub(r"//.*$", "", cleaned_code, flags=re.MULTILINE)  # C/Java注释
        cleaned_code = re.sub(r"/\*.*?\*/", "", cleaned_code, flags=re.DOTALL)  # 块注释
        cleaned_code = re.sub(r'"[^"]*"', "", cleaned_code)  # 字符串
        cleaned_code = re.sub(r"'[^']*'", "", cleaned_code)  # 字符串

        # 提取标识符和关键字
        tokens = re.findall(r"\b[a-zA-Z_][a-zA-Z0-9_]*\b", cleaned_code)

        return tokens

    def _extract_control_flow_patterns(self, code: str) -> List[str]:
        """提取控制流模式"""
        patterns = []

        # 常见控制流关键字
        control_keywords = [
            "if",
            "else",
            "elif",
            "for",
            "while",
            "switch",
            "case",
            "try",
            "catch",
            "finally",
            "break",
            "continue",
            "return",
        ]

        for keyword in control_keywords:
            count = len(re.findall(rf"\b{keyword}\b", code, re.IGNORECASE))
            if count > 0:
                patterns.append(f"{keyword}:{count}")

        return patterns

    def _extract_basic_function_signatures(self, code: str, language: CodeLanguage) -> List[str]:
        """提取基础函数签名"""
        signatures = []

        if language == CodeLanguage.PYTHON:
            # Python函数定义
            pattern = r"def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)"
            matches = re.findall(pattern, code)
            signatures.extend(matches)

        elif language in [CodeLanguage.C, CodeLanguage.CPP]:
            # C/C++函数定义
            pattern = r"(\w+)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)\s*{"
            matches = re.findall(pattern, code)
            signatures.extend([f"{ret_type} {func_name}" for ret_type, func_name in matches])

        elif language == CodeLanguage.JAVA:
            # Java方法定义
            pattern = r"(public|private|protected)?\s*(static)?\s*(\w+)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)"
            matches = re.findall(pattern, code)
            signatures.extend([f"{' '.join(filter(None, match))}" for match in matches])

        return signatures

    def _extract_basic_api_calls(self, code: str, language: CodeLanguage) -> List[str]:
        """提取基础API调用"""
        api_calls = []

        # 函数调用模式
        pattern = r"([a-zA-Z_][a-zA-Z0-9_]*)\s*\("
        matches = re.findall(pattern, code)
        api_calls.extend(matches)

        # 方法调用模式
        pattern = r"\.([a-zA-Z_][a-zA-Z0-9_]*)\s*\("
        matches = re.findall(pattern, code)
        api_calls.extend(matches)

        return api_calls

    def _calculate_code_metrics(self, code: str, ast_nodes: List[str]) -> Dict[str, float]:
        """计算代码指标"""
        lines = code.split("\n")

        return {
            "lines_of_code": len([line for line in lines if line.strip()]),
            "total_lines": len(lines),
            "cyclomatic_complexity": self._estimate_cyclomatic_complexity(code),
            "ast_node_count": len(ast_nodes),
            "unique_ast_nodes": len(set(ast_nodes)),
            "avg_line_length": sum(len(line) for line in lines) / max(1, len(lines)),
        }

    def _calculate_basic_code_metrics(self, code: str) -> Dict[str, float]:
        """计算基础代码指标"""
        lines = code.split("\n")

        return {
            "lines_of_code": len([line for line in lines if line.strip()]),
            "total_lines": len(lines),
            "cyclomatic_complexity": self._estimate_cyclomatic_complexity(code),
            "avg_line_length": sum(len(line) for line in lines) / max(1, len(lines)),
            "character_count": len(code),
        }

    def _estimate_cyclomatic_complexity(self, code: str) -> float:
        """估算圈复杂度"""
        # 简化的圈复杂度计算
        decision_points = ["if", "elif", "else", "for", "while", "case", "catch", "&&", "||", "?"]
        complexity = 1  # 基础路径

        for keyword in decision_points:
            complexity += len(re.findall(rf"\b{keyword}\b", code, re.IGNORECASE))

        return float(complexity)

    async def _combined_similarity_analysis(
        self, features1: CodeFeatures, features2: CodeFeatures, code1: str, code2: str
    ) -> Tuple[float, Dict[str, float]]:
        """综合相似性分析"""
        detailed_scores = {}

        # 1. 词法相似性（基于tokens）
        lexical_score = await self._jaccard_similarity(features1, features2, code1, code2)
        detailed_scores["lexical"] = lexical_score

        # 2. 结构相似性（基于AST）
        if features1.ast_nodes and features2.ast_nodes:
            structural_score = await self._ast_diff_similarity(features1, features2, code1, code2)
            detailed_scores["structural"] = structural_score
        else:
            structural_score = 0.0

        # 3. 语义相似性（基于AI嵌入）
        try:
            semantic_score = await self._ai_embedding_similarity(features1, features2, code1, code2)
            detailed_scores["semantic"] = semantic_score
        except Exception:
            semantic_score = 0.0

        # 4. API相似性
        api_score = await self._api_call_similarity(features1, features2)
        detailed_scores["api"] = api_score

        # 5. 函数签名相似性
        function_score = await self._function_signature_similarity(features1, features2)
        detailed_scores["function"] = function_score

        # 加权综合分数
        weights = {"lexical": 0.2, "structural": 0.3, "semantic": 0.3, "api": 0.1, "function": 0.1}

        combined_score = 0.0
        total_weight = 0.0

        for aspect, score in detailed_scores.items():
            if score > 0:  # 只计算有效分数
                weight = weights.get(aspect, 0.1)
                combined_score += score * weight
                total_weight += weight

        if total_weight > 0:
            combined_score /= total_weight

        return combined_score, detailed_scores

    async def _edit_distance_similarity(
        self, features1: CodeFeatures, features2: CodeFeatures, code1: str, code2: str
    ) -> float:
        """编辑距离相似性"""
        # 使用difflib计算序列相似性
        seq_matcher = difflib.SequenceMatcher(None, features1.tokens, features2.tokens)
        return seq_matcher.ratio()

    async def _jaccard_similarity(
        self, features1: CodeFeatures, features2: CodeFeatures, code1: str, code2: str
    ) -> float:
        """Jaccard相似性"""
        set1 = set(features1.tokens)
        set2 = set(features2.tokens)

        intersection = len(set1.intersection(set2))
        union = len(set1.union(set2))

        return intersection / union if union > 0 else 0.0

    async def _cosine_similarity(
        self, features1: CodeFeatures, features2: CodeFeatures, code1: str, code2: str
    ) -> float:
        """余弦相似性"""
        if not NUMPY_AVAILABLE:
            # 基础实现
            return await self._jaccard_similarity(features1, features2, code1, code2)

        # 创建token频率向量
        all_tokens = list(set(features1.tokens + features2.tokens))

        def create_vector(tokens: Any) -> Any:
            counter = Counter(tokens)
            return [counter.get(token, 0) for token in all_tokens]

        vec1 = np.array(create_vector(features1.tokens))
        vec2 = np.array(create_vector(features2.tokens))

        # 计算余弦相似性
        dot_product = np.dot(vec1, vec2)
        norm1 = np.linalg.norm(vec1)
        norm2 = np.linalg.norm(vec2)

        if norm1 == 0 or norm2 == 0:
            return 0.0

        return dot_product / (norm1 * norm2)

    async def _ast_diff_similarity(
        self, features1: CodeFeatures, features2: CodeFeatures, code1: str, code2: str
    ) -> float:
        """AST差异相似性"""
        if not features1.ast_nodes or not features2.ast_nodes:
            return 0.0

        # 使用序列相似性比较AST节点序列
        seq_matcher = difflib.SequenceMatcher(None, features1.ast_nodes, features2.ast_nodes)
        return seq_matcher.ratio()

    async def _token_sequence_similarity(
        self, features1: CodeFeatures, features2: CodeFeatures, code1: str, code2: str
    ) -> float:
        """token序列相似性"""
        seq_matcher = difflib.SequenceMatcher(None, features1.tokens, features2.tokens)
        return seq_matcher.ratio()

    async def _ngram_similarity(
        self, features1: CodeFeatures, features2: CodeFeatures, code1: str, code2: str
    ) -> float:
        """n-gram相似性"""

        def create_ngrams(tokens: Any, n: int = 3) -> Any:
            return [tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)]

        ngrams1 = set(create_ngrams(features1.tokens))
        ngrams2 = set(create_ngrams(features2.tokens))

        intersection = len(ngrams1.intersection(ngrams2))
        union = len(ngrams1.union(ngrams2))

        return intersection / union if union > 0 else 0.0

    async def _ai_embedding_similarity(
        self, features1: CodeFeatures, features2: CodeFeatures, code1: str, code2: str
    ) -> float:
        """AI嵌入相似性"""
        try:
            # 获取代码嵌入
            embedding1 = await self._get_code_embedding(code1, features1.language)
            embedding2 = await self._get_code_embedding(code2, features2.language)

            if embedding1 and embedding2:
                # 计算余弦相似性
                if NUMPY_AVAILABLE:
                    vec1 = np.array(embedding1)
                    vec2 = np.array(embedding2)
                    dot_product = np.dot(vec1, vec2)
                    norm1 = np.linalg.norm(vec1)
                    norm2 = np.linalg.norm(vec2)

                    if norm1 == 0 or norm2 == 0:
                        return 0.0

                    return dot_product / (norm1 * norm2)
                # 基础相似性计算
                return sum(a * b for a, b in zip(embedding1, embedding2)) / (
                    len(embedding1) * max(embedding1) * max(embedding2)
                )

            return 0.0

        except Exception as e:
            logger.error(f"AI嵌入相似性计算失败: {e}")
            return 0.0

    async def _get_code_embedding(self, code: str, language: CodeLanguage) -> Optional[List[float]]:
        """获取代码嵌入"""
        code_id = self._generate_code_id(code)

        # 检查缓存
        if code_id in self.embedding_cache:
            return self.embedding_cache[code_id]

        try:
            # 使用LLM生成嵌入
            result = await self.llm_manager.analyze_code(code, language, ModelType.CODE_SIMILARITY)

            embedding = result.result.get("embeddings", None)

            if embedding:
                # 缓存嵌入
                self.embedding_cache[code_id] = embedding
                return embedding

            return None

        except Exception as e:
            logger.error(f"代码嵌入生成失败: {e}")
            return None

    async def _api_call_similarity(self, features1: CodeFeatures, features2: CodeFeatures) -> float:
        """API调用相似性"""
        set1 = set(features1.api_calls)
        set2 = set(features2.api_calls)

        if not set1 and not set2:
            return 1.0  # 都没有API调用，认为相似

        intersection = len(set1.intersection(set2))
        union = len(set1.union(set2))

        return intersection / union if union > 0 else 0.0

    async def _function_signature_similarity(
        self, features1: CodeFeatures, features2: CodeFeatures
    ) -> float:
        """函数签名相似性"""
        set1 = set(features1.function_signatures)
        set2 = set(features2.function_signatures)

        if not set1 and not set2:
            return 1.0  # 都没有函数，认为相似

        intersection = len(set1.intersection(set2))
        union = len(set1.union(set2))

        return intersection / union if union > 0 else 0.0

    async def _detect_clone_type(
        self, features1: CodeFeatures, features2: CodeFeatures, similarity_score: float
    ) -> Optional[CloneType]:
        """检测克隆类型"""
        if similarity_score < 0.3:
            return None

        # Type 1: 精确克隆
        if similarity_score > 0.95:
            return CloneType.TYPE1

        # Type 2: 参数化克隆（高结构相似性但标识符不同）
        if similarity_score > 0.8:
            # 检查AST结构相似性
            if features1.ast_nodes and features2.ast_nodes:
                ast_similarity = len(
                    set(features1.ast_nodes).intersection(set(features2.ast_nodes))
                ) / len(set(features1.ast_nodes).union(set(features2.ast_nodes)))
                if ast_similarity > 0.9:
                    return CloneType.TYPE2

        # Type 3: 近似克隆
        if similarity_score > 0.6:
            return CloneType.TYPE3

        # Type 4: 语义克隆
        if similarity_score > 0.4:
            return CloneType.TYPE4

        return None

    def _determine_similarity_type(self, detailed_scores: Dict[str, float]) -> SimilarityType:
        """确定相似性类型"""
        max_score = max(detailed_scores.values()) if detailed_scores else 0.0

        for aspect, score in detailed_scores.items():
            if score == max_score:
                if aspect == "lexical":
                    return SimilarityType.LEXICAL
                if aspect == "structural":
                    return SimilarityType.STRUCTURAL
                if aspect == "semantic":
                    return SimilarityType.SEMANTIC
                if aspect in ["api", "function"]:
                    return SimilarityType.SYNTACTIC

        return SimilarityType.COMBINED

    async def _generate_similarity_explanation(
        self,
        features1: CodeFeatures,
        features2: CodeFeatures,
        similarity_score: float,
        clone_type: Optional[CloneType],
    ) -> str:
        """生成相似性解释"""
        explanations = []

        # 基础相似性描述
        if similarity_score > 0.9:
            explanations.append("代码片段高度相似")
        elif similarity_score > 0.7:
            explanations.append("代码片段具有显著相似性")
        elif similarity_score > 0.5:
            explanations.append("代码片段具有中等相似性")
        elif similarity_score > 0.3:
            explanations.append("代码片段具有轻微相似性")
        else:
            explanations.append("代码片段相似性较低")

        # 克隆类型描述
        if clone_type:
            clone_descriptions = {
                CloneType.TYPE1: "精确代码克隆（仅空白和注释不同）",
                CloneType.TYPE2: "参数化克隆（标识符和字面量不同）",
                CloneType.TYPE3: "近似克隆（存在语句增删）",
                CloneType.TYPE4: "语义克隆（不同实现相同功能）",
            }
            explanations.append(clone_descriptions[clone_type])

        # 特征相似性描述
        common_tokens = len(set(features1.tokens).intersection(set(features2.tokens)))
        if common_tokens > 0:
            explanations.append(f"共同token数量: {common_tokens}")

        common_apis = len(set(features1.api_calls).intersection(set(features2.api_calls)))
        if common_apis > 0:
            explanations.append(f"共同API调用: {common_apis}")

        return "；".join(explanations)

    async def _calculate_confidence(
        self,
        similarity_score: float,
        features1: CodeFeatures,
        features2: CodeFeatures,
        algorithm: SimilarityAlgorithm,
    ) -> float:
        """计算置信度"""
        base_confidence = similarity_score

        # 代码长度因子
        len1 = features1.code_metrics.get("lines_of_code", 1)
        len2 = features2.code_metrics.get("lines_of_code", 1)
        length_factor = min(len1, len2) / max(len1, len2)

        # 特征丰富度因子
        feature_richness = (
            min(
                len(features1.tokens) + len(features1.ast_nodes),
                len(features2.tokens) + len(features2.ast_nodes),
            )
            / 100.0
        )
        feature_factor = min(1.0, feature_richness)

        # 算法置信度
        algorithm_confidence = {
            SimilarityAlgorithm.AI_EMBEDDING: 0.9,
            SimilarityAlgorithm.COMBINED: 0.85,
            SimilarityAlgorithm.AST_DIFF: 0.8,
            SimilarityAlgorithm.COSINE: 0.75,
            SimilarityAlgorithm.JACCARD: 0.7,
            SimilarityAlgorithm.EDIT_DISTANCE: 0.65,
            SimilarityAlgorithm.TOKEN_SEQUENCE: 0.6,
            SimilarityAlgorithm.NGRAM: 0.6,
        }

        algo_factor = algorithm_confidence.get(algorithm, 0.5)

        # 综合置信度
        confidence = base_confidence * length_factor * feature_factor * algo_factor

        return min(1.0, confidence)

    def _update_statistics(self, result: SimilarityResult) -> None:
        """更新统计信息"""
        self.statistics["total_comparisons"] += 1

        # 算法使用统计
        algorithm_name = result.algorithm_used.value
        self.statistics["algorithm_usage"][algorithm_name] = (
            self.statistics["algorithm_usage"].get(algorithm_name, 0) + 1
        )

        # 相似性分布统计
        score_range = f"{int(result.similarity_score * 10) * 0.1:.1f}-{int(result.similarity_score * 10) * 0.1 + 0.1:.1f}"
        self.statistics["similarity_distribution"][score_range] = (
            self.statistics["similarity_distribution"].get(score_range, 0) + 1
        )

        # 平均处理时间
        total_time = self.statistics["average_processing_time"] * (
            self.statistics["total_comparisons"] - 1
        )
        self.statistics["average_processing_time"] = (
            total_time + result.processing_time
        ) / self.statistics["total_comparisons"]

    async def batch_similarity_analysis(
        self,
        code_pairs: List[Tuple[str, str, CodeLanguage, CodeLanguage]],
        algorithm: SimilarityAlgorithm = SimilarityAlgorithm.COMBINED,
    ) -> List[SimilarityResult]:
        """批量相似性分析

        Args:
            code_pairs: 代码对列表 [(code1, code2, lang1, lang2), ...]
            algorithm: 使用的相似性算法

        Returns:
            相似性分析结果列表
        """
        tasks = [
            self.analyze_similarity(code1, code2, lang1, lang2, algorithm)
            for code1, code2, lang1, lang2 in code_pairs
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理异常
        processed_results = []
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                logger.error(f"批量相似性分析第 {i} 个样本失败: {result}")
                # 创建失败结果
                code1, code2, lang1, lang2 = code_pairs[i]
                error_result = SimilarityResult(
                    code1_id=self._generate_code_id(code1),
                    code2_id=self._generate_code_id(code2),
                    similarity_score=0.0,
                    similarity_type=SimilarityType.SYNTACTIC,
                    algorithm_used=algorithm,
                    clone_type=None,
                    confidence=0.0,
                    processing_time=0.0,
                    explanation=f"处理失败: {result}",
                )
                processed_results.append(error_result)
            else:
                processed_results.append(result)

        return processed_results

    async def find_similar_code(
        self,
        target_code: str,
        target_language: CodeLanguage,
        code_database: List[Tuple[str, str, CodeLanguage]],
        threshold: float = 0.7,
    ) -> List[SimilarityResult]:
        """在代码库中搜索相似代码

        Args:
            target_code: 目标代码
            target_language: 目标代码语言
            code_database: 代码库 [(code_id, code, language), ...]
            threshold: 相似性阈值

        Returns:
            相似代码结果列表
        """
        similar_results = []

        for code_id, code, language in code_database:
            result = await self.analyze_similarity(target_code, code, target_language, language)

            if result.similarity_score >= threshold:
                result.metadata["database_code_id"] = code_id
                similar_results.append(result)

        # 按相似性分数排序
        similar_results.sort(key=lambda x: x.similarity_score, reverse=True)

        return similar_results

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = self.statistics.copy()
        stats["cache_size"] = len(self.feature_cache)
        stats["embedding_cache_size"] = len(self.embedding_cache)
        stats["supported_algorithms"] = [algo.value for algo in SimilarityAlgorithm]
        stats["supported_languages"] = [lang.value for lang in CodeLanguage]

        return stats

    def clear_cache(self) -> None:
        """清空缓存"""
        self.feature_cache.clear()
        self.embedding_cache.clear()
        logger.info("代码相似性分析器缓存已清空")


# 便捷函数
async def analyze_code_similarity(
    code1: str,
    code2: str,
    language1: str = "unknown",
    language2: str = "unknown",
    algorithm: str = "combined",
) -> Dict[str, Any]:
    """便捷的代码相似性分析函数

    Args:
        code1: 第一个代码片段
        code2: 第二个代码片段
        language1: 第一个代码的语言
        language2: 第二个代码的语言
        algorithm: 相似性算法

    Returns:
        相似性分析结果字典
    """
    analyzer = CodeSimilarityAnalyzer()

    # 转换参数
    lang1_enum = CodeLanguage.UNKNOWN
    for lang in CodeLanguage:
        if lang.value.lower() == language1.lower():
            lang1_enum = lang
            break

    lang2_enum = CodeLanguage.UNKNOWN
    for lang in CodeLanguage:
        if lang.value.lower() == language2.lower():
            lang2_enum = lang
            break

    algo_enum = SimilarityAlgorithm.COMBINED
    for algo in SimilarityAlgorithm:
        if algo.value.lower() == algorithm.lower():
            algo_enum = algo
            break

    result = await analyzer.analyze_similarity(code1, code2, lang1_enum, lang2_enum, algo_enum)

    # 转换为字典格式
    return {
        "similarity_score": result.similarity_score,
        "similarity_type": result.similarity_type.value,
        "algorithm_used": result.algorithm_used.value,
        "clone_type": result.clone_type.value if result.clone_type else None,
        "confidence": result.confidence,
        "processing_time": result.processing_time,
        "detailed_scores": result.detailed_scores,
        "explanation": result.explanation,
        "metadata": result.metadata,
    }
