from ..providers import AIRequestConfig, get_provider


"""
Binary Analysis Pipeline
----------------------

集成二进制特征提取、知识向量化和AI分析的端到端流水线。
"""

import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Union

from ....knowledge.binary_vectorization.feature_extractor import BinaryFeatureExtractor, FeatureType
from ....knowledge.binary_vectorization.models import BinaryFeatureSet
from ....knowledge.binary_vectorization.vectorizer import BinaryVectorizer, VectorizationMethod
from ..cache.semantic_cache import SemanticCache, SimilarityMethod
from ..prompts.prompt_manager import PromptCategory, PromptManager, PromptTemplate


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class AnalysisRequest:
    """二进制分析请求"""

    binary_path: str
    """二进制文件路径"""

    request_type: str
    """分析请求类型"""

    parameters: Dict[str, Any] = field(default_factory=dict)
    """请求参数"""

    id: str = field(default_factory=lambda: hashlib.md5(str(time.time()).encode()).hexdigest())  # nosec B324
    """请求唯一标识符"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """创建时间"""


@dataclass
class AnalysisResult:
    """二进制分析结果"""

    request_id: str
    """关联的请求ID"""

    status: str
    """分析状态：'success', 'failed', 'partial'"""

    result: Dict[str, Any]
    """分析结果"""

    feature_set_id: Optional[str] = None
    """特征集ID"""

    cached: bool = False
    """是否来自缓存"""

    processing_time: float = 0.0
    """处理时间（秒）"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """创建时间"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """额外元数据"""


class BinaryAnalysisPipeline:
    """二进制分析流水线"""

    def __init__(
        self,
        cache_dir: Optional[str] = None,
        models_dir: Optional[str] = None,
        prompts_dir: Optional[str] = None,
        temp_dir: Optional[str] = None,
        use_cache: bool = True,
        vectorization_method: VectorizationMethod = VectorizationMethod.TFIDF,
        similarity_threshold: float = 0.85,
        embedding_model: str = "all-MiniLM-L6-v2",
        use_radare2: bool = True,
        use_lief: bool = True,
    ):
        """
        初始化二进制分析流水线

        Args:
            cache_dir: 缓存目录
            models_dir: 模型目录
            prompts_dir: 提示词模板目录
            temp_dir: 临时文件目录
            use_cache: 是否使用缓存
            vectorization_method: 向量化方法
            similarity_threshold: 相似度阈值
            embedding_model: 嵌入模型名称
            use_radare2: 是否使用Radare2
            use_lief: 是否使用LIEF
        """
        self.cache_dir = cache_dir
        self.models_dir = models_dir
        self.prompts_dir = prompts_dir
        self.temp_dir = temp_dir
        self.use_cache = use_cache
        self.vectorization_method = vectorization_method

        # 创建必要的目录
        for dir_path in [cache_dir, models_dir, prompts_dir, temp_dir]:
            if dir_path and not os.path.exists(dir_path):
                os.makedirs(dir_path, exist_ok=True)

        # 初始化组件
        self.feature_extractor = BinaryFeatureExtractor(
            temp_dir=temp_dir, use_radare2=use_radare2, use_lief=use_lief
        )

        self.vectorizer = BinaryVectorizer(models_dir=models_dir)

        if use_cache:
            self.semantic_cache = SemanticCache(
                cache_dir=cache_dir,
                embedding_model=embedding_model,
                similarity_threshold=similarity_threshold,
                similarity_method=SimilarityMethod.HYBRID,
            )
        else:
            self.semantic_cache = None

        self.prompt_manager = PromptManager(templates_dir=prompts_dir, preload=True)

        # 流水线统计信息
        self.stats = {
            "total_requests": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "feature_extraction_time": 0.0,
            "vectorization_time": 0.0,
            "ai_processing_time": 0.0,
            "total_processing_time": 0.0,
            "average_time_per_request": 0.0,
        }

    def analyze_binary(
        self,
        binary_path: str,
        analysis_type: str,
        parameters: Optional[Dict[str, Any]] = None,
        force_extract: bool = False,
        feature_types: Optional[List[FeatureType]] = None,
        prompt_template_id: Optional[str] = None,
        prompt_variables: Optional[Dict[str, Any]] = None,
        model: Optional[str] = None,
    ) -> AnalysisResult:
        """
        分析二进制文件

        Args:
            binary_path: 二进制文件路径
            analysis_type: 分析类型
            parameters: 分析参数
            force_extract: 强制重新提取特征
            feature_types: 要提取的特征类型
            prompt_template_id: 提示词模板ID
            prompt_variables: 提示词变量
            model: AI模型名称

        Returns:
            分析结果
        """
        start_time = time.time()
        self.stats["total_requests"] += 1

        parameters = parameters or {}
        prompt_variables = prompt_variables or {}

        # 创建分析请求
        request = AnalysisRequest(
            binary_path=binary_path, request_type=analysis_type, parameters=parameters
        )

        # 检查缓存
        cached_result = None
        if self.use_cache and self.semantic_cache and not force_extract:
            cache_query = self._generate_cache_query(request)
            cache_entry = self.semantic_cache.get(cache_query, model)

            if cache_entry:
                self.stats["cache_hits"] += 1
                # 解析缓存的结果
                try:
                    cached_data = json.loads(cache_entry.response)
                    cached_result = AnalysisResult(
                        request_id=request.id,
                        status="success",
                        result=cached_data.get("result", {}),
                        feature_set_id=cached_data.get("feature_set_id"),
                        cached=True,
                        processing_time=0.0,
                        metadata=cached_data.get("metadata", {}),
                    )

                    logger.info(f"返回缓存分析结果: 请求={request.id}, 类型={analysis_type}")

                    elapsed_time = time.time() - start_time
                    self.stats["total_processing_time"] += elapsed_time
                    self._update_average_time()

                    return cached_result

                except Exception as e:
                    logger.warning(f"解析缓存结果失败: {e}")
                    # 继续进行新的分析

        self.stats["cache_misses"] += 1

        try:
            # 提取二进制特征
            extract_start = time.time()

            self.feature_extractor.set_binary(binary_path)
            feature_set = self.feature_extractor.extract_features(feature_types)

            extract_time = time.time() - extract_start
            self.stats["feature_extraction_time"] += extract_time

            logger.info(
                f"特征提取完成: 二进制={os.path.basename(binary_path)}, "
                f"特征数={len(feature_set.features)}, 耗时={extract_time:.2f}秒"
            )

            # 向量化特征
            vec_start = time.time()

            vectorized_set = self.vectorizer.vectorize_feature_set(
                feature_set, method=self.vectorization_method
            )

            vec_time = time.time() - vec_start
            self.stats["vectorization_time"] += vec_time

            logger.info(
                f"特征向量化完成: 向量数={len(vectorized_set.feature_vectors)}, "
                f"耗时={vec_time:.2f}秒"
            )

            # 准备提示词
            prompt = self._prepare_prompt(
                request, prompt_template_id, prompt_variables, feature_set
            )

            # 处理分析请求
            ai_start = time.time()

            # 这里是实际调用AI模型的地方
            # 在实际实现中，应该根据具体的AI接口实现
            # 这里只是示例，模拟调用AI获取分析结果
            ai_result = self._call_ai_model(prompt, model)

            ai_time = time.time() - ai_start
            self.stats["ai_processing_time"] += ai_time

            # 创建分析结果
            result = AnalysisResult(
                request_id=request.id,
                status="success",
                result=ai_result,
                feature_set_id=feature_set.id,
                cached=False,
                processing_time=time.time() - start_time,
                metadata={
                    "feature_count": len(feature_set.features),
                    "vector_count": len(feature_set.feature_vectors),
                    "extraction_time": extract_time,
                    "vectorization_time": vec_time,
                    "ai_processing_time": ai_time,
                    "extraction_method": "full",
                },
            )

            # 缓存结果
            if self.use_cache and self.semantic_cache:
                cache_query = self._generate_cache_query(request)
                cache_data = {
                    "result": ai_result,
                    "feature_set_id": feature_set.id,
                    "metadata": result.metadata,
                }

                self.semantic_cache.put(cache_query, json.dumps(cache_data), model=model)

                logger.debug(f"结果已缓存: 请求={request.id}, 类型={analysis_type}")

            logger.info(
                f"分析完成: 请求={request.id}, 类型={analysis_type}, "
                f"总耗时={result.processing_time:.2f}秒"
            )

            elapsed_time = time.time() - start_time
            self.stats["total_processing_time"] += elapsed_time
            self._update_average_time()

            return result

        except Exception as e:
            logger.error(f"分析失败: {e}", exc_info=True)

            # 创建失败结果
            result = AnalysisResult(
                request_id=request.id,
                status="failed",
                result={"error": str(e)},
                cached=False,
                processing_time=time.time() - start_time,
                metadata={"error": str(e), "error_type": type(e).__name__},
            )

            elapsed_time = time.time() - start_time
            self.stats["total_processing_time"] += elapsed_time
            self._update_average_time()

            return result

    def _generate_cache_query(self, request: AnalysisRequest) -> str:
        """
        生成缓存查询字符串

        Args:
            request: 分析请求

        Returns:
            缓存查询字符串
        """
        # 计算二进制文件哈希，避免使用文件路径
        try:
            with open(request.binary_path, "rb") as f:
                file_hash = hashlib.md5(f.read()).hexdigest()  # nosec B324
        except Exception:
            # 如果无法读取文件，使用路径的哈希
            file_hash = hashlib.md5(request.binary_path.encode()).hexdigest()  # nosec B324

        # 构建查询字符串
        query_parts = [f"binary_hash:{file_hash}", f"analysis_type:{request.request_type}"]

        # 添加重要参数
        for key, value in request.parameters.items():
            # 跳过非字符串可序列化的值
            if isinstance(value, (str, int, float, bool)) or value is None:
                query_parts.append(f"{key}:{value}")

        return " | ".join(query_parts)

    def _prepare_prompt(
        self,
        request: AnalysisRequest,
        template_id: Optional[str],
        variables: Dict[str, Any],
        feature_set: BinaryFeatureSet,
    ) -> str:
        """
        准备分析提示词

        Args:
            request: 分析请求
            template_id: 模板ID
            variables: 变量
            feature_set: 特征集

        Returns:
            完整提示词
        """
        # 如果没有指定模板，根据分析类型选择默认模板
        if not template_id:
            template_id = self._get_default_template_id(request.request_type)

        # 获取模板
        template = self.prompt_manager.get_template(template_id)

        if not template:
            logger.warning(f"找不到模板: {template_id}，使用基本提示词")
            # 使用基本提示词格式
            prompt = (
                f"分析以下二进制文件，提供关于'{request.request_type}'的详细分析：\n\n"
                f"文件名: {os.path.basename(request.binary_path)}\n"
                f"文件类型: {feature_set.file_type}\n"
                f"文件大小: {feature_set.metadata.get('file_size', 0)} 字节\n\n"
            )

            # 添加特征信息
            prompt += "提取的关键特征:\n"
            feature_summary = self._generate_feature_summary(feature_set)
            prompt += feature_summary

            return prompt

        # 准备模板变量
        template_vars = {}

        # 添加基本信息
        template_vars["file_name"] = os.path.basename(request.binary_path)
        template_vars["file_type"] = feature_set.file_type
        template_vars["file_size"] = feature_set.metadata.get("file_size", 0)

        # 添加特征摘要
        template_vars["features_summary"] = self._generate_feature_summary(feature_set)

        # 添加请求参数
        for key, value in request.parameters.items():
            template_vars[f"param_{key}"] = value

        # 合并用户提供的变量
        template_vars.update(variables)

        # 填充模板
        prompt = self._fill_template(template.template, template_vars)

        return prompt

    def _get_default_template_id(self, analysis_type: str) -> str:
        """
        获取默认模板ID

        Args:
            analysis_type: 分析类型

        Returns:
            默认模板ID
        """
        # 根据分析类型映射到相应的模板
        type_to_template = {
            "vulnerability": "vulnerability_detection_standard",
            "malware": "binary_analysis_basic",
            "function": "binary_analysis_basic",
            "security": "security_report_comprehensive",
            "knowledge": "binary_knowledge_extraction",
        }

        # 查找匹配的模板
        for key, template_id in type_to_template.items():
            if key in analysis_type.lower():
                return template_id

        # 默认返回基本分析模板
        return "binary_analysis_basic"

    def _fill_template(self, template_text: str, variables: Dict[str, Any]) -> str:
        """
        填充模板变量

        Args:
            template_text: 模板文本
            variables: 变量字典

        Returns:
            填充后的文本
        """
        import re

        # 替换模板变量 {{variable}}
        def replace_var(match: Any) -> Any:
            var_name = match.group(1).strip()
            value = variables.get(var_name, f"{{未定义的变量: {var_name}}}")
            return str(value)

        filled_text = re.sub(r"\{\{\s*([^}]+?)\s*\}\}", replace_var, template_text)

        return filled_text

    def _generate_feature_summary(self, feature_set: BinaryFeatureSet) -> str:
        """
        生成特征摘要

        Args:
            feature_set: 特征集

        Returns:
            特征摘要文本
        """
        summary = []

        # 获取特征类型统计
        feature_types = feature_set.get_feature_types()
        type_counts = {}

        for feature_type in feature_types:
            features = feature_set.get_features_by_type(feature_type)
            type_counts[feature_type] = len(features)

        # 添加特征统计
        summary.append(f"特征总数: {len(feature_set.features)}")
        summary.append("特征类型分布:")

        for feature_type, count in type_counts.items():
            summary.append(f"  - {feature_type}: {count}")

        # 添加重要特征样本
        important_types = ["import", "export", "function", "string"]

        for feature_type in important_types:
            if feature_type in type_counts and type_counts[feature_type] > 0:
                features = feature_set.get_features_by_type(feature_type)

                # 限制样本数量
                sample_size = min(10, len(features))
                samples = features[:sample_size]

                summary.append(f"\n{feature_type.capitalize()} 样本 (前 {sample_size}):")

                for i, feature in enumerate(samples, 1):
                    summary.append(f"  {i}. {feature.name}: {feature.value}")

        # 添加熵信息
        entropy_features = feature_set.get_features_by_type("entropy")
        if entropy_features:
            file_entropy = None
            section_entropies = []

            for feature in entropy_features:
                if feature.name == "file_entropy":
                    file_entropy = feature.value
                elif "section" in feature.name and "entropy" in feature.name:
                    section_entropies.append((feature.name, feature.value))

            if file_entropy:
                summary.append(f"\n文件熵: {file_entropy}")

            if section_entropies:
                summary.append("区段熵:")
                for name, value in section_entropies[:5]:  # 限制数量
                    summary.append(f"  - {name}: {value}")

        return "\n".join(summary)

    def _call_ai_model(self, prompt: str, model: Optional[str] = None) -> Dict[str, Any]:
        """
        调用AI模型进行分析

        Args:
            prompt: 提示词
            model: 模型名称

        Returns:
            AI分析结果
        """
        # 使用环境变量中定义的默认提供商类型
        provider_type = os.environ.get("AI_PROVIDER", "openai")
        model = model or os.environ.get("AI_MODEL", "gpt-4")

        logger.info(f"调用AI模型: {provider_type}/{model}")

        try:
            # 获取AI提供商
            provider = get_provider(provider_type)

            # 准备提示词
            system_prompt = """你是一位专业的二进制安全分析专家，擅长分析二进制文件并发现安全问题。
请根据提供的信息进行深入分析，重点关注潜在的漏洞、恶意行为和安全风险。
你的分析应该客观、详细且结构化，便于安全团队理解和采取行动。"""

            messages = provider.format_prompt(system_prompt, prompt)

            # 配置请求
            config = AIRequestConfig(
                temperature=0.1,  # 低温度以获得确定性结果
                max_tokens=4000,  # 为详细分析预留足够token
                timeout=120.0,  # 较长的超时时间
            )

            # 发送请求
            response = provider.chat(messages, model, config)

            # 检查是否有错误
            if "error" in response.metadata:
                logger.error(f"AI调用失败: {response.metadata['error']}")
                return {
                    "error": response.metadata["error"],
                    "analysis": "AI分析失败，请检查API设置和网络连接。",
                }

            # 尝试解析JSON结果
            try:
                # 检查是否返回了JSON格式
                if response.content.strip().startswith("{") and response.content.strip().endswith(
                    "}"
                ):
                    result = json.loads(response.content)
                    return result
            except json.JSONDecodeError:
                # 不是JSON格式，继续处理
                pass

            # 返回结构化结果
            return {
                "analysis": response.content,
                "model_info": {
                    "name": model,
                    "provider": provider_type,
                    "tokens": response.usage.get("total_tokens", 0),
                },
            }

        except Exception as e:
            logger.error(f"调用AI模型时出错: {e}", exc_info=True)
            return {
                "error": str(e),
                "analysis": "处理分析请求时发生错误。",
                "model_info": {"name": model or "未知", "error": str(e)},
            }

    def _update_average_time(self) -> None:
        """更新平均处理时间统计"""
        if self.stats["total_requests"] > 0:
            self.stats["average_time_per_request"] = (
                self.stats["total_processing_time"] / self.stats["total_requests"]
            )

    def get_stats(self) -> Dict[str, Any]:
        """
        获取流水线统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()

        # 添加缓存统计信息
        if self.use_cache and self.semantic_cache:
            cache_stats = self.semantic_cache.get_stats()
            stats["cache"] = cache_stats

        return stats

    def clear_cache(self) -> bool:
        """
        清除缓存

        Returns:
            是否成功清除
        """
        if self.use_cache and self.semantic_cache:
            self.semantic_cache.clear()
            return True
        return False
