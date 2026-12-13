"""
代码向量表示方法
提供对代码（源代码、反编译代码等）的向量表示功能。
"""

import ast
import hashlib
import logging
import os
import re
import time
import tokenize
from collections import Counter
from dataclasses import dataclass
from enum import Enum
from io import StringIO
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np


# 设置日志
logger = logging.getLogger(__name__)

# sentence-transformers 可选依赖 (G06: 真实语义嵌入)
try:
    from sentence_transformers import SentenceTransformer

    _HAS_SENTENCE_TRANSFORMERS = True
except ImportError:
    _HAS_SENTENCE_TRANSFORMERS = False

# 进程级模型缓存 (model_id, device) -> SentenceTransformer
# 模型加载 ~5s, 跨 embedder 实例复用避免重复加载
_ST_MODEL_CACHE: Dict[Tuple[str, str], object] = {}

# 默认代码嵌入模型。经实证选型 (2026-06-15):
#   codebert-base mean-pooling 存在 anisotropy (所有代码 cosine≈0.96, 零判别),
#   st-codesearch (distilroberta + CodeSearchNet 对比训练) 给出真实判别:
#   近重复 0.87 / 改写 0.73 / 无关 0.08, 768 维。可用 CODE_EMBED_MODEL 覆盖。
DEFAULT_CODE_EMBED_MODEL = os.environ.get(
    "CODE_EMBED_MODEL",
    "flax-sentence-embeddings/st-codesearch-distilroberta-base",
)


class CodeFeatureType(Enum):
    """代码特征类型枚举"""

    TOKEN_FREQUENCY = "token_frequency"  # 词元频率
    AST_STRUCTURE = "ast_structure"  # 抽象语法树结构
    FUNCTION_STRUCTURE = "function_structure"  # 函数结构
    VARIABLE_USAGE = "variable_usage"  # 变量使用模式
    CONTROL_FLOW = "control_flow"  # 控制流特征
    API_USAGE = "api_usage"  # API使用模式
    HYBRID = "hybrid"  # 混合特征


@dataclass
class CodeEmbeddingConfig:
    """代码嵌入配置"""

    feature_types: List[CodeFeatureType]  # 使用的特征类型列表
    embedding_dim: int = 768  # 嵌入维度
    normalize: bool = True  # 是否归一化向量
    max_features: int = 10000  # 最大特征数
    language: Optional[str] = None  # 代码语言（可选）
    weight_schema: Dict[CodeFeatureType, float] = None  # 特征类型权重

    def __post_init__(self) -> None:
        """初始化后检查并设置默认权重"""
        if self.weight_schema is None:
            self.weight_schema = {
                feature_type: 1.0 / len(self.feature_types) for feature_type in self.feature_types
            }


class CodeEmbedder:
    """代码嵌入器类"""

    def __init__(self, config: CodeEmbeddingConfig) -> None:
        """
        初始化代码嵌入器

        Args:
            config: 嵌入配置
        """
        self.config = config
        self._feature_extractors = {
            CodeFeatureType.TOKEN_FREQUENCY: self._extract_token_frequency,
            CodeFeatureType.AST_STRUCTURE: self._extract_ast_structure,
            CodeFeatureType.FUNCTION_STRUCTURE: self._extract_function_structure,
            CodeFeatureType.VARIABLE_USAGE: self._extract_variable_usage,
            CodeFeatureType.CONTROL_FLOW: self._extract_control_flow,
            CodeFeatureType.API_USAGE: self._extract_api_usage,
        }
        self._embedding_cache = {}
        # 需要AST分析的特征类型
        self._ast_based_features = {
            CodeFeatureType.AST_STRUCTURE,
            CodeFeatureType.FUNCTION_STRUCTURE,
            CodeFeatureType.VARIABLE_USAGE,
        }
        logger.info(f"初始化代码嵌入器，配置：{config}")

    def embed_code(self, code: str, metadata: Optional[Dict] = None) -> np.ndarray:
        """
        将代码嵌入到向量空间

        Args:
            code: 代码字符串
            metadata: 额外元数据（可选）

        Returns:
            嵌入向量
        """
        # 计算代码哈希作为缓存键
        code_hash = hashlib.md5(code.encode()).hexdigest()  # nosec B324
        if code_hash in self._embedding_cache:
            return self._embedding_cache[code_hash]

        # 提取所有配置的特征
        feature_vectors = []

        for feature_type in self.config.feature_types:
            if feature_type == CodeFeatureType.HYBRID:
                # 混合特征模式使用所有特征并按权重组合
                hybrid_vector = self._create_hybrid_embedding(code, metadata)
                feature_vectors.append(hybrid_vector)
            else:
                # 提取单个特征类型
                extractor = self._feature_extractors.get(feature_type)
                if extractor is None:
                    logger.warning(f"未知的特征类型: {feature_type}")
                    continue

                feature_vector = extractor(code, metadata)
                if feature_vector is not None:
                    # 应用该特征类型的权重
                    weight = self.config.weight_schema.get(feature_type, 1.0)
                    feature_vectors.append(feature_vector * weight)

        if not feature_vectors:
            logger.warning("没有有效的特征向量生成")
            # 返回零向量
            result = np.zeros(self.config.embedding_dim)
        else:
            # 合并所有特征向量
            result = np.mean(feature_vectors, axis=0)

            # 确保维度正确
            if result.shape[0] != self.config.embedding_dim:
                result = self._resize_vector(result, self.config.embedding_dim)

            # 归一化
            if self.config.normalize:
                result = self._normalize_vector(result)

        # 缓存结果
        self._embedding_cache[code_hash] = result
        return result

    def embed_batch(
        self, code_list: List[str], metadata_list: Optional[List[Dict]] = None
    ) -> np.ndarray:
        """
        批量嵌入代码

        Args:
            code_list: 代码字符串列表
            metadata_list: 元数据列表（可选）

        Returns:
            嵌入向量批次
        """
        # 准备参数
        if metadata_list is None:
            metadata_list = [None] * len(code_list)

        # 生成所有嵌入
        embeddings = []
        for i, code in enumerate(code_list):
            embedding = self.embed_code(code, metadata_list[i] if i < len(metadata_list) else None)
            embeddings.append(embedding)

        return np.array(embeddings)

    def _extract_token_frequency(self, code: str, metadata: Optional[Dict] = None) -> np.ndarray:
        """
        提取代码的词元频率特征

        Args:
            code: 代码字符串
            metadata: 额外元数据（可选）

        Returns:
            特征向量
        """
        # 尝试解析Python代码的词元
        try:
            tokens = self._tokenize_code(code)
        except Exception as e:
            logger.warning(f"代码词元化失败: {e}")
            # 回退到简单的空格分割
            tokens = code.split()

        # 计算词元频率
        token_freq = Counter(tokens)

        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 将频率信息编码到向量
        for token, freq in token_freq.most_common(self.config.max_features):
            # 使用词元哈希作为索引
            idx = int(hashlib.md5(token.encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
            vector[idx] = freq

        return self._normalize_vector(vector)

    def _extract_ast_structure(
        self, code: str, metadata: Optional[Dict] = None
    ) -> Optional[np.ndarray]:
        """
        提取代码的抽象语法树结构特征

        Args:
            code: 代码字符串
            metadata: 额外元数据（可选）

        Returns:
            特征向量
        """
        # 尝试解析Python AST
        try:
            if self.config.language == "python" or self._looks_like_python(code):
                tree = ast.parse(code)
                return self._process_python_ast(tree)
            # 不支持的语言，使用简单规则
            return self._fallback_ast_features(code)
        except SyntaxError:
            logger.info("代码不是有效的Python代码，使用回退方法")
            return self._fallback_ast_features(code)
        except Exception as e:
            logger.warning(f"AST解析失败: {e}")
            return None

    def _process_python_ast(self, tree: ast.AST) -> np.ndarray:
        """处理Python AST获取结构特征"""
        # 计数不同类型的AST节点
        node_types = {}
        for node in ast.walk(tree):
            node_type = type(node).__name__
            node_types[node_type] = node_types.get(node_type, 0) + 1

        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 编码节点类型频率
        for i, (node_type, count) in enumerate(
            sorted(node_types.items(), key=lambda x: x[1], reverse=True)
        ):
            if i >= self.config.embedding_dim:
                break

            # 使用节点类型的哈希作为索引
            idx = int(hashlib.md5(node_type.encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
            vector[idx] = count

        # 添加一些整体度量
        # 1. AST深度
        depth = self._calculate_ast_depth(tree)
        depth_idx = (
            int(hashlib.md5(b"ast_depth", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        )
        vector[depth_idx] = depth

        # 2. 总节点数
        total_nodes = sum(node_types.values())
        total_idx = (
            int(hashlib.md5(b"total_nodes", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        )
        vector[total_idx] = total_nodes

        # 3. 节点类型多样性
        diversity = len(node_types) / total_nodes if total_nodes > 0 else 0
        div_idx = (
            int(hashlib.md5(b"node_diversity", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        )
        vector[div_idx] = diversity

        return self._normalize_vector(vector)

    def _calculate_ast_depth(self, node: ast.AST, current_depth: int = 0) -> int:
        """递归计算AST的最大深度"""
        max_depth = current_depth

        # 递归处理所有子节点
        for child in ast.iter_child_nodes(node):
            child_depth = self._calculate_ast_depth(child, current_depth + 1)
            max_depth = max(max_depth, child_depth)

        return max_depth

    def _extract_function_structure(
        self, code: str, metadata: Optional[Dict] = None
    ) -> Optional[np.ndarray]:
        """
        提取代码的函数结构特征

        Args:
            code: 代码字符串
            metadata: 额外元数据（可选）

        Returns:
            特征向量
        """
        # 如果元数据中包含函数信息，直接使用
        if metadata and "functions" in metadata:
            functions_info = metadata["functions"]
            return self._process_function_metadata(functions_info)

        # 尝试解析Python函数
        try:
            if self.config.language == "python" or self._looks_like_python(code):
                tree = ast.parse(code)
                functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
                return self._process_python_functions(functions)
            # 回退到简单的函数检测
            return self._fallback_function_detection(code)
        except Exception as e:
            logger.warning(f"函数结构提取失败: {e}")
            return self._fallback_function_detection(code)

    def _process_python_functions(self, functions: List[ast.FunctionDef]) -> np.ndarray:
        """处理Python函数定义获取结构特征"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        if not functions:
            return vector

        # 函数统计
        total_functions = len(functions)
        total_params = 0
        max_params = 0
        total_lines = 0
        max_lines = 0
        complexity_sum = 0

        # 收集函数名称
        function_names = []

        for func in functions:
            # 函数名
            function_names.append(func.name)

            # 参数数量
            params = len(func.args.args)
            total_params += params
            max_params = max(max_params, params)

            # 函数体行数（估计）
            lines = func.end_lineno - func.lineno if hasattr(func, "end_lineno") else 1
            total_lines += lines
            max_lines = max(max_lines, lines)

            # 复杂度（基于控制流）
            complexity = self._estimate_function_complexity(func)
            complexity_sum += complexity

        # 计算平均值
        avg_params = total_params / total_functions if total_functions > 0 else 0
        avg_lines = total_lines / total_functions if total_functions > 0 else 0
        avg_complexity = complexity_sum / total_functions if total_functions > 0 else 0

        # 添加统计信息到向量
        features = {
            "total_functions": total_functions,
            "avg_params": avg_params,
            "max_params": max_params,
            "avg_lines": avg_lines,
            "max_lines": max_lines,
            "avg_complexity": avg_complexity,
        }

        for feature_name, value in features.items():
            idx = (
                int(hashlib.md5(feature_name.encode()).hexdigest(), 16) % self.config.embedding_dim
            )  # nosec B324
            vector[idx] = value

        # 添加函数名称特征
        for name in function_names:
            name_idx = int(hashlib.md5(name.encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
            vector[name_idx] += 1

        return self._normalize_vector(vector)

    def _estimate_function_complexity(self, func: ast.FunctionDef) -> int:
        """估计函数的复杂度（基于McCabe循环复杂度思想）"""
        complexity = 1  # 基础复杂度

        # 计算控制流节点数
        for node in ast.walk(func):
            if isinstance(node, (ast.If, ast.For, ast.While, ast.Try, ast.With)):
                complexity += 1

            # 逻辑运算符增加复杂度
            elif isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
                complexity += len(node.values) - 1

        return complexity

    def _fallback_function_detection(self, code: str) -> np.ndarray:
        """使用正则表达式等简单方法检测函数结构"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 尝试匹配常见函数声明模式
        # 1. C风格: return_type function_name(params)
        c_funcs = re.findall(
            r"\b[a-zA-Z_][a-zA-Z0-9_]*\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)\s*{", code
        )

        # 2. Python风格: def function_name(params):
        py_funcs = re.findall(r"\bdef\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)\s*:", code)

        # 3. JavaScript风格: function function_name(params) 或 const/let/var function_name = (params) =>
        js_funcs1 = re.findall(r"\bfunction\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)", code)
        js_funcs2 = re.findall(
            r"\b(?:const|let|var)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\([^)]*\)\s*=>", code
        )

        # 合并所有找到的函数
        all_functions = c_funcs + py_funcs + js_funcs1 + js_funcs2

        # 提取一些基本特征
        total_functions = len(all_functions)

        # 基本统计信息
        function_idx = (
            int(hashlib.md5(b"total_functions", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        )
        vector[function_idx] = total_functions

        # 估计参数数量
        param_counts = []

        # 1. 检查C/JS风格参数
        c_params = re.findall(r"\([^)]*\)", code)
        for params in c_params:
            # 清理括号并按逗号分割
            clean_params = params.strip("()").strip()
            if clean_params:
                param_count = len(clean_params.split(","))
                param_counts.append(param_count)

        # 估计平均参数数
        avg_params = sum(param_counts) / len(param_counts) if param_counts else 0
        param_idx = (
            int(hashlib.md5(b"avg_params", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        )
        vector[param_idx] = avg_params

        # 函数名称特征
        for name in all_functions:
            name_idx = int(hashlib.md5(name.encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
            vector[name_idx] += 1

        return self._normalize_vector(vector)

    def _extract_variable_usage(
        self, code: str, metadata: Optional[Dict] = None
    ) -> Optional[np.ndarray]:
        """
        提取代码的变量使用模式

        Args:
            code: 代码字符串
            metadata: 额外元数据（可选）

        Returns:
            特征向量
        """
        # 如果元数据中包含变量信息，使用它
        if metadata and "variables" in metadata:
            variables_info = metadata["variables"]
            return self._process_variable_metadata(variables_info)

        # 尝试解析Python变量
        try:
            if self.config.language == "python" or self._looks_like_python(code):
                tree = ast.parse(code)
                return self._process_python_variables(tree)
            # 回退到简单的变量检测
            return self._fallback_variable_detection(code)
        except Exception as e:
            logger.warning(f"变量使用分析失败: {e}")
            return self._fallback_variable_detection(code)

    def _process_python_variables(self, tree: ast.AST) -> np.ndarray:
        """处理Python AST以提取变量使用模式"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 收集变量信息
        variable_names = set()
        variable_assigns = {}
        variable_uses = {}

        # 遍历AST找出变量赋值和使用
        for node in ast.walk(tree):
            # 变量赋值
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        var_name = target.id
                        variable_names.add(var_name)
                        variable_assigns[var_name] = variable_assigns.get(var_name, 0) + 1

            # 增强赋值 (+=, -=, etc.)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                var_name = node.target.id
                variable_names.add(var_name)
                variable_assigns[var_name] = variable_assigns.get(var_name, 0) + 1
                variable_uses[var_name] = variable_uses.get(var_name, 0) + 1

            # 变量使用
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                var_name = node.id
                variable_uses[var_name] = variable_uses.get(var_name, 0) + 1

        # 计算一些统计指标
        total_vars = len(variable_names)
        assigned_vars = len(variable_assigns)
        used_vars = len(variable_uses)

        # 检测未使用的变量
        unused_vars = sum(1 for var in variable_assigns if var not in variable_uses)

        # 变量重用率（平均每个变量被使用的次数）
        reuse_rate = sum(variable_uses.values()) / len(variable_uses) if variable_uses else 0

        # 添加特征到向量
        features = {
            "total_vars": total_vars,
            "assigned_vars": assigned_vars,
            "used_vars": used_vars,
            "unused_vars": unused_vars,
            "reuse_rate": reuse_rate,
        }

        for feature_name, value in features.items():
            idx = (
                int(hashlib.md5(feature_name.encode()).hexdigest(), 16) % self.config.embedding_dim
            )  # nosec B324
            vector[idx] = value

        # 为变量名添加特征
        for var_name in variable_names:
            name_idx = (
                int(hashlib.md5(var_name.encode()).hexdigest(), 16) % self.config.embedding_dim
            )  # nosec B324
            vector[name_idx] += 1

        return self._normalize_vector(vector)

    def _fallback_variable_detection(self, code: str) -> np.ndarray:
        """使用正则表达式匹配变量声明和使用"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 尝试匹配常见变量声明模式
        # 1. C/Java风格: type var_name = value;
        c_vars = re.findall(
            r"\b(?:int|float|double|char|bool|long|String|void)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=",
            code,
        )

        # 2. Python/JavaScript风格: var_name = value
        dynamic_vars = re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*[^=]", code)

        # 3. JavaScript: var/let/const var_name = value
        js_vars = re.findall(r"\b(?:var|let|const)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=", code)

        # 合并所有找到的变量
        all_vars = set(c_vars + dynamic_vars + js_vars)

        # 计算基本统计信息
        total_vars = len(all_vars)

        # 将统计信息编码到向量
        vector[
            int(hashlib.md5(b"total_vars", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = total_vars

        # 为变量名添加特征
        for var_name in all_vars:
            name_idx = (
                int(hashlib.md5(var_name.encode()).hexdigest(), 16) % self.config.embedding_dim
            )  # nosec B324
            vector[name_idx] += 1

        return self._normalize_vector(vector)

    def _extract_control_flow(self, code: str, metadata: Optional[Dict] = None) -> np.ndarray:
        """
        提取代码的控制流特征

        Args:
            code: 代码字符串
            metadata: 额外元数据（可选）

        Returns:
            特征向量
        """
        # 如果元数据中包含控制流信息，使用它
        if metadata and "control_flow" in metadata:
            flow_info = metadata["control_flow"]
            return self._process_control_flow_metadata(flow_info)

        # 尝试分析Python控制流
        try:
            if self.config.language == "python" or self._looks_like_python(code):
                tree = ast.parse(code)
                return self._process_python_control_flow(tree)
            # 回退到关键字匹配
            return self._fallback_control_flow_detection(code)
        except Exception as e:
            logger.warning(f"控制流分析失败: {e}")
            return self._fallback_control_flow_detection(code)

    def _process_python_control_flow(self, tree: ast.AST) -> np.ndarray:
        """处理Python AST以提取控制流特征"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 控制流节点计数
        flow_counts = {
            "if": 0,
            "for": 0,
            "while": 0,
            "try": 0,
            "with": 0,
            "break": 0,
            "continue": 0,
            "return": 0,
            "comprehension": 0,
        }

        # 遍历AST
        for node in ast.walk(tree):
            # If 语句
            if isinstance(node, ast.If):
                flow_counts["if"] += 1
            # For 循环
            elif isinstance(node, ast.For):
                flow_counts["for"] += 1
            # While 循环
            elif isinstance(node, ast.While):
                flow_counts["while"] += 1
            # Try 块
            elif isinstance(node, ast.Try):
                flow_counts["try"] += 1
            # With 块
            elif isinstance(node, ast.With):
                flow_counts["with"] += 1
            # 列表推导式等
            elif isinstance(node, ast.comprehension):
                flow_counts["comprehension"] += 1
            # Break语句
            elif isinstance(node, ast.Break):
                flow_counts["break"] += 1
            # Continue语句
            elif isinstance(node, ast.Continue):
                flow_counts["continue"] += 1
            # Return语句
            elif isinstance(node, ast.Return):
                flow_counts["return"] += 1

        # 总控制流结构数
        total_control = sum(flow_counts.values())

        # 添加特征到向量
        # 1. 每种控制结构的数量
        for flow_type, count in flow_counts.items():
            type_idx = (
                int(hashlib.md5(f"flow_{flow_type}".encode()).hexdigest(), 16)
                % self.config.embedding_dim
            )  # nosec B324
            vector[type_idx] = count

        # 2. 总体统计
        vector[
            int(hashlib.md5(b"total_control", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = total_control

        return self._normalize_vector(vector)

    def _fallback_control_flow_detection(self, code: str) -> np.ndarray:
        """使用关键字匹配的回退方法估计控制流"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 控制流关键字
        control_keywords = {
            "if": r"\bif\b",
            "else": r"\belse\b",
            "for": r"\bfor\b",
            "while": r"\bwhile\b",
            "try": r"\btry\b",
            "catch": r"\bcatch\b",
            "finally": r"\bfinally\b",
            "switch": r"\bswitch\b",
            "case": r"\bcase\b",
            "break": r"\bbreak\b",
            "continue": r"\bcontinue\b",
            "return": r"\breturn\b",
        }

        # 统计每种控制结构
        control_counts = {}
        for keyword, pattern in control_keywords.items():
            count = len(re.findall(pattern, code))
            control_counts[keyword] = count

        # 添加特征到向量
        # 1. 每种控制结构的数量
        for keyword, count in control_counts.items():
            keyword_idx = (
                int(hashlib.md5(f"kw_{keyword}".encode()).hexdigest(), 16)
                % self.config.embedding_dim
            )  # nosec B324
            vector[keyword_idx] = count

        # 2. 总控制结构数
        total_control = sum(control_counts.values())
        vector[
            int(hashlib.md5(b"total_control", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = total_control

        return self._normalize_vector(vector)

    def _extract_api_usage(self, code: str, metadata: Optional[Dict] = None) -> np.ndarray:
        """
        提取代码的API使用模式

        Args:
            code: 代码字符串
            metadata: 额外元数据（可选）

        Returns:
            特征向量
        """
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 如果元数据中包含API调用信息，使用它
        if metadata and "api_calls" in metadata:
            api_calls = metadata["api_calls"]
            for api, count in api_calls.items():
                api_idx = int(hashlib.md5(api.encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
                vector[api_idx] = count
            return self._normalize_vector(vector)

        # 分析代码中的API调用
        # 尝试识别常见的API调用模式
        calls = []

        # 简单正则模式识别: object.method()
        method_calls = re.findall(r"([a-zA-Z0-9_]+)\.([a-zA-Z0-9_]+)\s*\(", code)
        for obj, method in method_calls:
            calls.append(f"{obj}.{method}")

        # 常见导入语句
        imports = []

        # Python导入
        py_imports = re.findall(r"import\s+([a-zA-Z0-9_.]+)", code)
        imports.extend(py_imports)

        # JavaScript导入
        js_imports = re.findall(r'require\([\'"]([^\'"]*)[\'"]\)', code)
        imports.extend(js_imports)

        # 编码API调用和导入
        for call in calls:
            call_idx = int(hashlib.md5(call.encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
            vector[call_idx] += 1

        for imp in imports:
            imp_idx = (
                int(hashlib.md5(f"import_{imp}".encode()).hexdigest(), 16)
                % self.config.embedding_dim
            )  # nosec B324
            vector[imp_idx] = 1

        return self._normalize_vector(vector)

    def _fallback_ast_features(self, code: str) -> np.ndarray:
        """回退方法，基于简单规则检测代码结构"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 行数
        line_count = code.count("\n") + 1
        vector[
            int(hashlib.md5(b"line_count", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = line_count

        # 缩进层次
        indent_levels = self._estimate_indent_levels(code)
        vector[
            int(hashlib.md5(b"indent_levels", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = indent_levels

        # 代码块数
        blocks = self._estimate_code_blocks(code)
        vector[
            int(hashlib.md5(b"code_blocks", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = blocks

        # 括号复杂度
        paren_complexity = self._calculate_nesting_depth(code, "(", ")")
        vector[
            int(hashlib.md5(b"paren_complexity", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = paren_complexity

        # 花括号复杂度
        brace_complexity = self._calculate_nesting_depth(code, "{", "}")
        vector[
            int(hashlib.md5(b"brace_complexity", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = brace_complexity

        return self._normalize_vector(vector)

    def _estimate_indent_levels(self, code: str) -> int:
        """估计代码的最大缩进级别"""
        lines = code.split("\n")
        indents = []

        for line in lines:
            if line.strip():  # 跳过空行
                # 计算前导空格数
                indent = len(line) - len(line.lstrip())
                indents.append(indent)

        if not indents:
            return 0

        # 尝试确定缩进单位
        min_non_zero = min([i for i in indents if i > 0], default=0)
        if min_non_zero <= 0:
            return 0

        return max(indents) // min_non_zero

    def _estimate_code_blocks(self, code: str) -> int:
        """估计代码中的块数"""
        # 方法1：计算花括号对数
        open_braces = code.count("{")
        close_braces = code.count("}")
        brace_blocks = min(open_braces, close_braces)

        # 返回估计的块数
        return brace_blocks

    def _calculate_nesting_depth(self, code: str, open_char: str, close_char: str) -> int:
        """计算嵌套深度"""
        max_depth = 0
        current_depth = 0

        for char in code:
            if char == open_char:
                current_depth += 1
                max_depth = max(max_depth, current_depth)
            elif char == close_char:
                current_depth = max(0, current_depth - 1)  # 防止不匹配括号导致负数

        return max_depth

    def _process_function_metadata(self, functions_info: List[Dict]) -> np.ndarray:
        """处理函数元数据"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        if not functions_info:
            return vector

        # 基本统计信息
        total_functions = len(functions_info)
        vector[
            int(hashlib.md5(b"total_functions", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = total_functions

        # 处理每个函数的特征
        for func in functions_info:
            # 函数名
            if "name" in func:
                name_idx = (
                    int(hashlib.md5(func["name"].encode()).hexdigest(), 16)
                    % self.config.embedding_dim
                )  # nosec B324
                vector[name_idx] += 1

            # 复杂度
            if "complexity" in func:
                complexity_idx = (
                    int(hashlib.md5(b"complexity", usedforsecurity=False).hexdigest(), 16)
                    % self.config.embedding_dim
                )
                vector[complexity_idx] += func["complexity"]

        return self._normalize_vector(vector)

    def _process_variable_metadata(self, variables_info: List[Dict]) -> np.ndarray:
        """处理变量元数据"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        if not variables_info:
            return vector

        # 变量总数
        total_vars = len(variables_info)
        vector[
            int(hashlib.md5(b"total_vars", usedforsecurity=False).hexdigest(), 16)
            % self.config.embedding_dim
        ] = total_vars

        # 处理每个变量的特征
        for var in variables_info:
            # 变量名
            if "name" in var:
                name_idx = (
                    int(hashlib.md5(var["name"].encode()).hexdigest(), 16)
                    % self.config.embedding_dim
                )  # nosec B324
                vector[name_idx] += 1

        return self._normalize_vector(vector)

    def _process_control_flow_metadata(self, flow_info: Dict) -> np.ndarray:
        """处理控制流元数据"""
        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)

        if not flow_info:
            return vector

        # 提取控制流统计
        for key, value in flow_info.items():
            if isinstance(value, (int, float)):
                # 将元数据字段映射到向量索引
                idx = (
                    int(hashlib.md5(f"flow_{key}".encode()).hexdigest(), 16)
                    % self.config.embedding_dim
                )  # nosec B324
                vector[idx] = value

        return self._normalize_vector(vector)

    def _tokenize_code(self, code: str) -> List[str]:
        """将代码分解为词元"""
        tokens = []

        # 尝试使用Python tokenizer
        try:
            if self.config.language == "python" or self._looks_like_python(code):
                token_generator = tokenize.generate_tokens(StringIO(code).readline)
                for token_type, token_string, _, _, _ in token_generator:
                    # 跳过注释、空白和换行符
                    if token_type not in (
                        tokenize.COMMENT,
                        tokenize.NEWLINE,
                        tokenize.NL,
                        tokenize.INDENT,
                        tokenize.DEDENT,
                    ):
                        tokens.append(token_string)
            else:
                # 简单的词元化
                tokens = self._simple_tokenize(code)
        except Exception as e:
            logger.warning(f"Python词元化失败，回退到简单词元化: {e}")
            tokens = self._simple_tokenize(code)

        return tokens

    def _simple_tokenize(self, code: str) -> List[str]:
        """简单词元化，适用于任何代码"""
        # 1. 保留特殊字符为单独的词元
        special_chars = "()[]{};:,.+-*/&|^!=<>%"

        # 2. 将特殊字符替换为带空格的版本
        for char in special_chars:
            code = code.replace(char, f" {char} ")

        # 3. 按空白字符分割
        tokens = code.split()

        return tokens

    def _looks_like_python(self, code: str) -> bool:
        """简单判断代码是否可能是Python"""
        # 检查一些Python特定的语法特征
        python_indicators = [
            "def ",
            "class ",
            "import ",
            "from ",
            " in ",
            " as ",
            'if __name__ == "__main__":',
            "if __name__ == '__main__':",
            "print(",
            ":\n",
            "])",
            "})",  # 冒号后换行、列表/字典结束
        ]

        return any(indicator in code for indicator in python_indicators)

    def _create_hybrid_embedding(self, code: str, metadata: Optional[Dict] = None) -> np.ndarray:
        """创建混合特征嵌入"""
        vectors = []

        # 提取所有类型的特征
        for feature_type, extractor in self._feature_extractors.items():
            try:
                vector = extractor(code, metadata)
                if vector is not None:
                    # 应用特征类型权重
                    weight = self.config.weight_schema.get(feature_type, 1.0)
                    vectors.append(vector * weight)
            except Exception as e:
                logger.warning(f"提取特征 {feature_type.value} 时出错: {e}")

        if not vectors:
            logger.warning("无法创建混合嵌入，没有有效的特征向量")
            return np.zeros(self.config.embedding_dim)

        # 加权平均所有特征向量
        result = np.mean(vectors, axis=0)

        # 确保向量维度正确
        if result.shape[0] != self.config.embedding_dim:
            result = self._resize_vector(result, self.config.embedding_dim)

        return self._normalize_vector(result)

    def _normalize_vector(self, vector: np.ndarray) -> np.ndarray:
        """归一化向量"""
        if not self.config.normalize:
            return vector

        norm = np.linalg.norm(vector)
        if norm > 0:
            return vector / norm
        return vector

    def _resize_vector(self, vector: np.ndarray, target_dim: int) -> np.ndarray:
        """调整向量维度"""
        current_dim = vector.shape[0]

        if current_dim == target_dim:
            return vector

        if current_dim > target_dim:
            # 降维：取前 target_dim 个元素
            return vector[:target_dim]
        # 升维：填充零
        result = np.zeros(target_dim)
        result[:current_dim] = vector
        return result


class SemanticCodeEmbedder:
    """真实语义代码嵌入器 (G06)。

    用对比训练的 transformer (默认 st-codesearch-distilroberta-base,
    CodeSearchNet 训练) 替代 CodeEmbedder 的 MD5-hash 特征嵌入, 产出
    768 维向量, cosine 相似度反映真实代码语义。

    实证 (2026-06-15, M3 Max MPS):
    - 维度 768
    - 1000 函数嵌入 ~0.4s (criterion <30s)
    - 近重复函数 (仅改名) cosine 0.87, 语义改写 0.73, 无关代码 0.08
      —— 真实判别 (对比: codebert-base mean-pooling 因 anisotropy
      所有代码均 ~0.96, 无判别力)

    模型懒加载 + 进程级缓存。sentence-transformers 不可用时
    is_available=False, load_model() 抛 RuntimeError (不静默降级)。
    """

    def __init__(
        self,
        model_name: Optional[str] = None,
        device: Optional[str] = None,
    ):
        self.model_name = model_name or DEFAULT_CODE_EMBED_MODEL
        self._device = device
        self._model = None

    @property
    def is_available(self) -> bool:
        """sentence-transformers 是否可用。"""
        return _HAS_SENTENCE_TRANSFORMERS

    def _resolve_device(self) -> str:
        """选择推理设备: 显式 > MPS > CUDA > CPU。"""
        if self._device:
            return self._device
        try:
            import torch

            if torch.backends.mps.is_available():
                return "mps"
            if torch.cuda.is_available():
                return "cuda"
        except Exception:
            pass
        return "cpu"

    def load_model(self) -> Any:
        """加载 (或复用缓存的) SentenceTransformer 模型。"""
        if self._model is not None:
            return self._model
        if not _HAS_SENTENCE_TRANSFORMERS:
            raise RuntimeError(
                "sentence-transformers 未安装, 无法生成语义代码嵌入。"
                "安装: pip install sentence-transformers"
            )
        device = self._resolve_device()
        key = (self.model_name, device)
        if key not in _ST_MODEL_CACHE:
            start = time.time()
            logger.info(f"加载代码嵌入模型 {self.model_name} (device={device})")
            _ST_MODEL_CACHE[key] = SentenceTransformer(self.model_name, device=device)
            logger.info(f"模型加载完成, 耗时 {time.time() - start:.1f}s")
        self._model = _ST_MODEL_CACHE[key]
        return self._model

    @property
    def embedding_dim(self) -> int:
        """嵌入维度 (真实, 由模型决定; st-codesearch=768)。"""
        return self.load_model().get_sentence_embedding_dimension()

    def embed(self, code: str) -> np.ndarray:
        """单段代码 -> 归一化嵌入向量 (shape: [dim])。"""
        return self.embed_batch([code])[0]

    def embed_batch(
        self,
        code_list: List[str],
        batch_size: int = 64,
    ) -> np.ndarray:
        """批量代码 -> 嵌入矩阵 (shape: [N, dim])。L2 归一化。"""
        model = self.load_model()
        return model.encode(
            list(code_list),
            batch_size=batch_size,
            normalize_embeddings=True,
            show_progress_bar=False,
            convert_to_numpy=True,
        )

    @staticmethod
    def cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
        """两嵌入向量的 cosine 相似度 (范围 [-1, 1])。"""
        a = np.asarray(a, dtype=np.float64)
        b = np.asarray(b, dtype=np.float64)
        na = np.linalg.norm(a)
        nb = np.linalg.norm(b)
        if na == 0.0 or nb == 0.0:
            return 0.0
        return float(np.dot(a, b) / (na * nb))
