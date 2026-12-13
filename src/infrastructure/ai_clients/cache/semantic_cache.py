"""
Semantic Cache
-------------

提供基于语义相似度的缓存系统，用于缓存和检索AI响应。
"""

import hashlib
import json
import logging
import os
import pickle
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import numpy as np


# 【c704 性能优化】懒加载导入——重型依赖延迟到实际使用时才导入
# 【根因】sentence_transformers + faiss 在模块级 try/except 导入——拉入 torch 等重型依赖链
# ——导致 API 模块导入时间显著增加（semantic_cache 是第二个重型依赖导入路径）
# 【修复】改为懒加载——在 initialize() 方法内延迟导入——模块导入时不再触发重型依赖加载
# 【效果】API 模块导入时间显著降低（与 chroma_adapter.py 的懒加载修复同构）


def _lazy_import_sentence_transformers() -> Any:
    """懒加载导入 sentence_transformers（延迟到实际使用时）。"""
    try:
        from sentence_transformers import SentenceTransformer

        return SentenceTransformer, True
    except ImportError:
        return None, False


def _lazy_import_faiss() -> Any:
    """懒加载导入 faiss（延迟到实际使用时）。"""
    try:
        import faiss

        return faiss, True
    except ImportError:
        return None, False


# 配置日志
logger = logging.getLogger(__name__)


class SimilarityMethod(Enum):
    """相似度计算方法"""

    EMBEDDING = "embedding"
    """使用嵌入模型计算相似度"""

    LEXICAL = "lexical"
    """使用词汇级别的相似度（如Jaccard或编辑距离）"""

    HYBRID = "hybrid"
    """混合使用嵌入和词汇相似度"""

    CONTEXT = "context"
    """基于上下文感知的相似度（考虑查询内容的语义结构）"""

    SECURITY = "security"
    """安全分析专用相似度（P0-T4.3: 考虑漏洞类型、严重性、CWE ID等）"""


class SecurityAnalysisType(Enum):
    """安全分析类型枚举 (P0-T4.3)"""

    MASVS_COMPLIANCE = "masvs_compliance"
    """MASVS合规检测"""

    PLAY_INTEGRITY = "play_integrity"
    """Play Integrity分析"""

    ROOT_DETECTION = "root_detection"
    """Root检测绕过分析"""

    VULNERABILITY_SCAN = "vulnerability_scan"
    """漏洞扫描"""

    CODE_AUDIT = "code_audit"
    """代码审计"""

    CRYPTO_ANALYSIS = "crypto_analysis"
    """加密分析"""

    NETWORK_SECURITY = "network_security"
    """网络安全分析"""

    DATA_LEAKAGE = "data_leakage"
    """数据泄露检测"""


@dataclass
class SecurityCacheKey:
    """安全分析缓存键 (P0-T4.3)

    复合键结构：APK哈希 + 分析类型 + 分析级别
    支持精确匹配和语义匹配两种模式
    """

    apk_hash: str
    """APK文件SHA256哈希"""

    analysis_type: SecurityAnalysisType
    """分析类型"""

    analysis_level: str = "standard"
    """分析级别: basic, standard, deep, comprehensive"""

    model_version: str = ""
    """模型版本（用于缓存失效）"""

    masvs_version: str = "2.1"
    """MASVS版本"""

    def to_cache_key(self) -> str:
        """生成缓存键字符串"""
        key_parts = [
            f"sec:{self.apk_hash[:16]}",  # APK哈希前16位
            self.analysis_type.value,
            self.analysis_level,
        ]
        if self.model_version:
            key_parts.append(f"v{self.model_version}")
        return ":".join(key_parts)

    @classmethod
    def from_context(cls, context: Dict[str, Any]) -> Optional["SecurityCacheKey"]:
        """从上下文创建安全缓存键"""
        apk_hash = context.get("apk_hash") or context.get("binary_hash")
        analysis_type_str = context.get("analysis_type", "vulnerability_scan")

        if not apk_hash:
            return None

        try:
            analysis_type = SecurityAnalysisType(analysis_type_str)
        except ValueError:
            analysis_type = SecurityAnalysisType.VULNERABILITY_SCAN

        return cls(
            apk_hash=apk_hash,
            analysis_type=analysis_type,
            analysis_level=context.get("analysis_level", "standard"),
            model_version=context.get("model_version", ""),
            masvs_version=context.get("masvs_version", "2.1"),
        )


@dataclass
class CacheEntry:
    """语义缓存条目"""

    query: str
    """原始查询文本"""

    response: str
    """AI响应内容"""

    embedding: Optional[List[float]] = None
    """查询的向量嵌入"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """额外元数据"""

    created_at: float = field(default_factory=time.time)
    """创建时间戳"""

    model: str = ""
    """用于生成响应的模型"""

    token_count: int = 0
    """响应使用的token数量"""

    tags: Set[str] = field(default_factory=set)
    """缓存条目标签"""

    query_context: Dict[str, Any] = field(default_factory=dict)
    """查询上下文信息"""

    def to_dict(self) -> Dict[str, Any]:
        """将缓存条目转换为字典"""
        return {
            "query": self.query,
            "response": self.response,
            "embedding": self.embedding,
            "metadata": self.metadata,
            "created_at": self.created_at,
            "model": self.model,
            "token_count": self.token_count,
            "tags": list(self.tags) if self.tags else [],
            "query_context": self.query_context,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CacheEntry":
        """从字典创建缓存条目"""
        tags_set = set(data.get("tags", [])) if isinstance(data.get("tags"), list) else set()

        return cls(
            query=data["query"],
            response=data["response"],
            embedding=data.get("embedding"),
            metadata=data.get("metadata", {}),
            created_at=data.get("created_at", time.time()),
            model=data.get("model", ""),
            token_count=data.get("token_count", 0),
            tags=tags_set,
            query_context=data.get("query_context", {}),
        )


class SemanticCache:
    """语义缓存系统，使用向量相似度匹配查询"""

    def __init__(
        self,
        cache_dir: Optional[str] = None,
        embedding_model: str = "all-MiniLM-L6-v2",
        similarity_threshold: float = 0.85,
        max_entries: int = 10000,
        similarity_method: SimilarityMethod = SimilarityMethod.HYBRID,
        ttl: Optional[int] = 86400,  # 默认缓存24小时
        preload: bool = True,
        use_index: bool = True,
        vector_dimension: int = 384,  # 默认维度，与all-MiniLM-L6-v2匹配
        auto_save: bool = True,
    ):
        """
        初始化语义缓存

        Args:
            cache_dir: 缓存存储目录
            embedding_model: 嵌入模型名称
            similarity_threshold: 相似度阈值，超过阈值认为查询相似
            max_entries: 最大缓存条目数
            similarity_method: 相似度计算方法
            ttl: 缓存生存时间(秒)，None表示永不过期
            preload: 是否在初始化时预加载缓存
            use_index: 是否使用FAISS索引加速相似度搜索
            vector_dimension: 向量维度
            auto_save: 是否自动保存缓存
        """
        self.cache_dir = cache_dir
        if cache_dir:
            os.makedirs(cache_dir, exist_ok=True)

        self.embedding_model_name = embedding_model
        self.similarity_threshold = similarity_threshold
        self.max_entries = max_entries
        self.similarity_method = similarity_method
        self.ttl = ttl
        # 【c704 性能优化】懒加载——在 __init__ 中解析 FAISS 可用性（延迟导入）
        _, faiss_available = _lazy_import_faiss()
        self.use_index = use_index and faiss_available
        self.vector_dimension = vector_dimension
        self.auto_save = auto_save

        # 缓存存储
        self.entries: Dict[str, CacheEntry] = {}
        self.key_to_id: Dict[str, int] = {}  # 缓存键到向量ID的映射

        # 添加线程锁
        self.lock = threading.RLock()

        # 加载嵌入模型（如果可用）
        self.embedding_model = None
        if similarity_method in [
            SimilarityMethod.EMBEDDING,
            SimilarityMethod.HYBRID,
            SimilarityMethod.CONTEXT,
        ]:
            self._load_embedding_model()

        # 初始化向量索引
        self.index = None
        if self.use_index:
            self._init_vector_index()

        # 统计信息
        self.stats = {
            "total_queries": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "exact_matches": 0,
            "semantic_matches": 0,
            "last_cleanup": time.time(),
        }

        # 预加载缓存
        if preload and cache_dir:
            self._load_cache()

    def _load_embedding_model(self) -> None:
        """加载嵌入模型"""
        # 【c704 性能优化】懒加载导入——在方法内延迟导入重型依赖
        SentenceTransformer, available = _lazy_import_sentence_transformers()
        if not available:
            logger.warning("sentence-transformers库不可用，将回退到词汇相似度")
            return

        try:
            self.embedding_model = SentenceTransformer(self.embedding_model_name)
            # 更新向量维度
            self.vector_dimension = self.embedding_model.get_sentence_embedding_dimension()
            logger.info(
                f"已加载嵌入模型: {self.embedding_model_name} (维度: {self.vector_dimension})"
            )
        except Exception as e:
            logger.error(f"加载嵌入模型失败: {e}")
            self.embedding_model = None

    def _init_vector_index(self) -> None:
        """初始化向量索引"""
        # 【c704 性能优化】懒加载导入——在方法内延迟导入重型依赖
        faiss, available = _lazy_import_faiss()
        if not available:
            logger.warning("FAISS库不可用，将使用线性搜索")
            return

        try:
            # 创建索引 - 内积索引(IP)用于余弦相似度
            self.index = faiss.IndexFlatIP(self.vector_dimension)
            logger.debug(f"已初始化FAISS索引 (维度: {self.vector_dimension})")
        except Exception as e:
            logger.error(f"初始化FAISS索引失败: {e}")
            self.index = None
            self.use_index = False

    def _load_cache(self) -> None:
        """从磁盘加载缓存"""
        if not self.cache_dir:
            return

        with self.lock:
            cache_file = os.path.join(self.cache_dir, "semantic_cache.pkl")
            index_file = os.path.join(self.cache_dir, "vector_index.bin")

            # 加载缓存条目
            if os.path.exists(cache_file):
                try:
                    with open(cache_file, "rb") as f:
                        data = pickle.load(f)
                        self.entries = data.get("entries", {})
                        self.key_to_id = data.get("key_to_id", {})
                        self.stats = data.get("stats", self.stats)

                    # 清理过期条目
                    self._cleanup_expired()

                    logger.info(f"已从磁盘加载 {len(self.entries)} 条缓存条目")
                except Exception as e:
                    logger.error(f"加载缓存失败: {e}")
                    self.entries = {}
                    self.key_to_id = {}

            # 重建向量索引
            if self.use_index and self.index is not None:
                if os.path.exists(index_file) and len(self.entries) > 0:
                    try:
                        # 尝试加载索引
                        self.index = faiss.read_index(index_file)
                        logger.info(f"已从磁盘加载向量索引 (向量数: {self.index.ntotal})")
                    except Exception as e:
                        logger.warning(f"加载向量索引失败，将重建索引: {e}")
                        self._rebuild_index()
                else:
                    # 如果索引文件不存在，重建索引
                    self._rebuild_index()

    def _rebuild_index(self) -> None:
        """重建向量索引"""
        if not self.use_index or self.index is None:
            return

        with self.lock:
            try:
                # 清空索引
                self.index = faiss.IndexFlatIP(self.vector_dimension)
                self.key_to_id = {}

                # 添加所有向量
                vectors = []
                keys = []

                for key, entry in self.entries.items():
                    if entry.embedding is not None:
                        vectors.append(entry.embedding)
                        keys.append(key)

                if vectors:
                    # 转换为NumPy数组并添加到索引
                    vectors_array = np.array(vectors).astype("float32")

                    # 规范化向量（用于余弦相似度）
                    faiss.normalize_L2(vectors_array)

                    # 添加到索引
                    self.index.add(vectors_array)

                    # 更新键到ID的映射
                    self.key_to_id = {key: i for i, key in enumerate(keys)}

                    logger.info(f"已重建向量索引 (向量数: {len(vectors)})")

            except Exception as e:
                logger.error(f"重建向量索引失败: {e}")
                self.index = None
                self.use_index = False

    def _save_cache(self) -> None:
        """保存缓存到磁盘"""
        if not self.cache_dir or not self.auto_save:
            return

        with self.lock:
            cache_file = os.path.join(self.cache_dir, "semantic_cache.pkl")
            index_file = os.path.join(self.cache_dir, "vector_index.bin")

            # 保存缓存条目
            try:
                data = {"entries": self.entries, "key_to_id": self.key_to_id, "stats": self.stats}

                with open(cache_file, "wb") as f:
                    pickle.dump(data, f)
                logger.debug(f"已保存 {len(self.entries)} 条缓存条目到磁盘")
            except Exception as e:
                logger.error(f"保存缓存失败: {e}")

            # 保存向量索引
            if self.use_index and self.index is not None and self.index.ntotal > 0:
                try:
                    faiss.write_index(self.index, index_file)
                    logger.debug(f"已保存向量索引到磁盘 (向量数: {self.index.ntotal})")
                except Exception as e:
                    logger.error(f"保存向量索引失败: {e}")

    def _cleanup_expired(self) -> int:
        """
        清理过期的缓存条目

        Returns:
            清理的条目数量
        """
        if self.ttl is None:
            return 0

        with self.lock:
            now = time.time()
            expire_time = now - self.ttl

            expired_keys = [
                key for key, entry in self.entries.items() if entry.created_at < expire_time
            ]

            # 从索引中移除过期条目
            if self.use_index and self.index is not None and expired_keys:
                self._rebuild_index()  # 简单起见，完全重建索引
            else:
                # 从字典中移除过期条目
                for key in expired_keys:
                    del self.entries[key]
                    if key in self.key_to_id:
                        del self.key_to_id[key]

            count = len(expired_keys)
            if count > 0:
                logger.debug(f"已清理 {count} 条过期缓存条目")
                # 记录最后清理时间
                self.stats["last_cleanup"] = now

            return count

    def _compute_key(self, query: str, context: Optional[Dict[str, Any]] = None) -> str:
        """
        计算查询的唯一键

        Args:
            query: 查询文本
            context: 查询上下文（可选）

        Returns:
            唯一键
        """
        # 标准化查询：移除多余空格，转换为小写
        normalized_query = re.sub(r"\s+", " ", query).strip().lower()

        # 创建哈希输入
        hash_input = normalized_query

        # 如果有上下文，添加到哈希输入
        if context:
            # 将上下文转换为稳定的字符串表示
            context_str = json.dumps(context, sort_keys=True)
            hash_input += context_str

        # 计算哈希
        return hashlib.md5(hash_input.encode("utf-8")).hexdigest()  # nosec B324

    def _compute_embedding(self, text: str) -> Optional[List[float]]:
        """
        计算文本的嵌入向量

        Args:
            text: 输入文本

        Returns:
            嵌入向量
        """
        if self.embedding_model is None:
            return None

        try:
            # 生成嵌入向量
            embedding = self.embedding_model.encode(text)

            # 标准化向量（用于余弦相似度）
            if self.use_index:
                norm = np.linalg.norm(embedding)
                if norm > 0:
                    embedding = embedding / norm

            return embedding.tolist()
        except Exception as e:
            logger.error(f"计算嵌入向量失败: {e}")
            return None

    def _find_similar_with_index(
        self, query_embedding: List[float], top_k: int = 5
    ) -> List[Tuple[str, float]]:
        """
        使用向量索引查找相似查询

        Args:
            query_embedding: 查询嵌入向量
            top_k: 返回的最相似结果数量

        Returns:
            (缓存键, 相似度分数) 的列表
        """
        if not self.use_index or self.index is None:
            return []

        with self.lock:
            try:
                # 准备查询向量
                query_vector = np.array([query_embedding]).astype("float32")

                # 规范化查询向量
                faiss.normalize_L2(query_vector)

                # 搜索最相似的向量
                scores, indices = self.index.search(query_vector, min(top_k, self.index.ntotal))

                # 转换结果
                results = []
                id_to_key = {v: k for k, v in self.key_to_id.items()}

                for i, (score, idx) in enumerate(zip(scores[0], indices[0])):
                    if idx != -1 and idx in id_to_key:  # -1表示无效结果
                        key = id_to_key[idx]
                        # FAISS内积是余弦相似度
                        similarity = float(score)
                        results.append((key, similarity))

                return results

            except Exception as e:
                logger.error(f"向量索引搜索失败: {e}")
                return []

    def _compute_similarity(
        self,
        query1: str,
        query2: str,
        embedding1: Optional[List[float]] = None,
        embedding2: Optional[List[float]] = None,
        context1: Optional[Dict[str, Any]] = None,
        context2: Optional[Dict[str, Any]] = None,
    ) -> float:
        """
        计算两个查询之间的相似度

        Args:
            query1: 第一个查询
            query2: 第二个查询
            embedding1: 第一个查询的嵌入向量（可选）
            embedding2: 第二个查询的嵌入向量（可选）
            context1: 第一个查询的上下文（可选）
            context2: 第二个查询的上下文（可选）

        Returns:
            相似度分数 [0, 1]
        """
        # 根据相似度方法选择计算方式
        if self.similarity_method == SimilarityMethod.EMBEDDING:
            # 使用嵌入向量计算相似度
            if embedding1 is None:
                embedding1 = self._compute_embedding(query1)
            if embedding2 is None:
                embedding2 = self._compute_embedding(query2)

            if embedding1 is None or embedding2 is None:
                # 回退到词汇相似度
                return self._compute_lexical_similarity(query1, query2)

            return self._compute_embedding_similarity(embedding1, embedding2)

        if self.similarity_method == SimilarityMethod.LEXICAL:
            # 使用词汇相似度
            return self._compute_lexical_similarity(query1, query2)

        if self.similarity_method == SimilarityMethod.HYBRID:
            # 混合使用嵌入和词汇相似度
            lexical_score = self._compute_lexical_similarity(query1, query2)

            # 如果词汇相似度很低，无需计算嵌入相似度
            if lexical_score < 0.3:
                return lexical_score

            # 计算嵌入相似度
            if embedding1 is None:
                embedding1 = self._compute_embedding(query1)
            if embedding2 is None:
                embedding2 = self._compute_embedding(query2)

            if embedding1 is None or embedding2 is None:
                return lexical_score

            embedding_score = self._compute_embedding_similarity(embedding1, embedding2)

            # 加权平均（嵌入相似度权重更高）
            return 0.3 * lexical_score + 0.7 * embedding_score

        if self.similarity_method == SimilarityMethod.CONTEXT:
            # 上下文感知相似度

            # 1. 先计算基本相似度
            base_similarity = self._compute_similarity(
                query1,
                query2,
                embedding1,
                embedding2,
                None,
                None,  # 不考虑上下文
            )

            # 如果基本相似度低，直接返回
            if base_similarity < 0.5:
                return base_similarity

            # 2. 考虑上下文因素
            context_similarity = 1.0  # 默认上下文相似度

            if context1 and context2:
                # 计算上下文相似度
                context_similarity = self._compute_context_similarity(context1, context2)

                # 加权平均（基本相似度权重更高）
                return 0.7 * base_similarity + 0.3 * context_similarity

            return base_similarity

        # 默认使用词汇相似度
        return self._compute_lexical_similarity(query1, query2)

    def _compute_embedding_similarity(
        self, embedding1: List[float], embedding2: List[float]
    ) -> float:
        """
        计算两个嵌入向量之间的余弦相似度

        Args:
            embedding1: 第一个嵌入向量
            embedding2: 第二个嵌入向量

        Returns:
            余弦相似度 [0, 1]
        """
        # 转换为numpy数组
        vec1 = np.array(embedding1)
        vec2 = np.array(embedding2)

        # 计算余弦相似度
        dot_product = np.dot(vec1, vec2)
        norm1 = np.linalg.norm(vec1)
        norm2 = np.linalg.norm(vec2)

        if norm1 == 0 or norm2 == 0:
            return 0.0

        return max(0.0, min(1.0, dot_product / (norm1 * norm2)))

    def _compute_lexical_similarity(self, text1: str, text2: str) -> float:
        """
        计算两个文本之间的词汇相似度

        Args:
            text1: 第一个文本
            text2: 第二个文本

        Returns:
            Jaccard相似度 [0, 1]
        """

        # 标准化文本：移除特殊字符，转换为小写
        def normalize(text: Any) -> Any:
            text = text.lower()
            text = re.sub(r"[^\w\s]", " ", text)
            text = re.sub(r"\s+", " ", text).strip()
            return text

        norm_text1 = normalize(text1)
        norm_text2 = normalize(text2)

        # 分词
        words1 = set(norm_text1.split())
        words2 = set(norm_text2.split())

        # 计算Jaccard相似度
        intersection = len(words1.intersection(words2))
        union = len(words1.union(words2))

        if union == 0:
            return 0.0

        return intersection / union

    def _compute_context_similarity(
        self, context1: Dict[str, Any], context2: Dict[str, Any]
    ) -> float:
        """
        计算两个上下文之间的相似度

        Args:
            context1: 第一个上下文
            context2: 第二个上下文

        Returns:
            上下文相似度 [0, 1]
        """
        # 比较上下文中的关键字段
        # 这里简单起见，只检查一些常见的分析相关字段

        # 字段相似度权重
        weights = {
            "binary_hash": 0.5,  # 二进制哈希是最重要的
            "analysis_type": 0.3,  # 分析类型也很重要
            "feature_types": 0.1,  # 特征类型次要
            "depth": 0.05,  # 分析深度
            "filter": 0.05,  # 过滤器
        }

        total_similarity = 0.0
        total_weight = 0.0

        # 计算各字段相似度
        for field, weight in weights.items():
            if field in context1 and field in context2:
                # 字段存在于两个上下文中
                value1 = context1[field]
                value2 = context2[field]

                # 根据字段类型计算相似度
                field_similarity = 0.0

                if field == "binary_hash":
                    # 二进制哈希完全相同则相似度为1，否则为0
                    field_similarity = 1.0 if value1 == value2 else 0.0

                elif field == "analysis_type":
                    # 分析类型相同则相似度为1，否则为0
                    field_similarity = 1.0 if value1 == value2 else 0.0

                elif (
                    field == "feature_types"
                    and isinstance(value1, list)
                    and isinstance(value2, list)
                ):
                    # 特征类型列表的集合相似度
                    set1 = set(value1)
                    set2 = set(value2)
                    intersection = len(set1.intersection(set2))
                    union = len(set1.union(set2))
                    field_similarity = intersection / union if union > 0 else 0.0

                elif field in ["depth", "filter"]:
                    # 其他字段简单比较
                    field_similarity = 1.0 if value1 == value2 else 0.0

                total_similarity += weight * field_similarity
                total_weight += weight

        # 如果没有共同字段，返回默认相似度0
        if total_weight == 0:
            return 0.0

        # 返回加权平均相似度
        return total_similarity / total_weight

    def get(
        self, query: str, model: Optional[str] = None, context: Optional[Dict[str, Any]] = None
    ) -> Optional[CacheEntry]:
        """
        根据查询获取缓存响应

        Args:
            query: 查询文本
            model: 模型名称（可选，用于模型特定缓存）
            context: 查询上下文（可选）

        Returns:
            缓存条目，如果没有匹配则返回None
        """
        # 更新统计信息
        self.stats["total_queries"] += 1

        # 清理过期条目
        if time.time() - self.stats["last_cleanup"] > 3600:  # 每小时最多清理一次
            self._cleanup_expired()

        # 计算查询键
        query_key = self._compute_key(query, context)

        with self.lock:
            # 精确匹配
            if query_key in self.entries:
                entry = self.entries[query_key]

                # 如果指定了模型，检查模型匹配
                if model and entry.model and model != entry.model:
                    # 模型不匹配，尝试语义匹配
                    pass
                else:
                    # 更新统计信息
                    self.stats["cache_hits"] += 1
                    self.stats["exact_matches"] += 1

                    logger.debug(f"缓存命中（精确匹配）: {query[:30]}...")
                    return entry

            # 语义匹配

            # 1. 计算查询嵌入
            query_embedding = self._compute_embedding(query)

            if query_embedding is None:
                # 嵌入模型不可用，无法进行语义匹配
                self.stats["cache_misses"] += 1
                return None

            # 2. 查找相似查询
            if self.use_index and self.index is not None:
                # 使用向量索引进行快速搜索
                similar_entries = self._find_similar_with_index(query_embedding)

                # 过滤候选项
                candidates = []
                for key, score in similar_entries:
                    # 跳过模型不匹配的条目
                    entry = self.entries.get(key)
                    if not entry:
                        continue

                    if model and entry.model and model != entry.model:
                        continue

                    # 检查上下文相似度
                    if context and entry.query_context:
                        # 如果使用上下文感知相似度
                        if self.similarity_method == SimilarityMethod.CONTEXT:
                            context_similarity = self._compute_context_similarity(
                                context, entry.query_context
                            )
                            # 如果上下文相似度过低，跳过此候选项
                            if context_similarity < 0.7:
                                continue

                    # 增加候选项
                    candidates.append((entry, score))

                # 按相似度排序
                candidates.sort(key=lambda x: x[1], reverse=True)

                # 检查最相似的候选项
                if candidates and candidates[0][1] >= self.similarity_threshold:
                    # 更新统计信息
                    self.stats["cache_hits"] += 1
                    self.stats["semantic_matches"] += 1

                    logger.debug(
                        f"缓存命中（向量索引，分数={candidates[0][1]:.3f}）: {query[:30]}..."
                    )
                    return candidates[0][0]
            else:
                # 线性搜索
                best_match = None
                best_score = 0.0

                for entry in self.entries.values():
                    # 如果指定了模型，检查模型匹配
                    if model and entry.model and model != entry.model:
                        continue

                    # 检查上下文
                    if context and self.similarity_method == SimilarityMethod.CONTEXT:
                        # 使用上下文感知相似度
                        similarity = self._compute_similarity(
                            query,
                            entry.query,
                            query_embedding,
                            entry.embedding,
                            context,
                            entry.query_context,
                        )
                    else:
                        # 不考虑上下文
                        similarity = self._compute_similarity(
                            query, entry.query, query_embedding, entry.embedding
                        )

                    if similarity > self.similarity_threshold and similarity > best_score:
                        best_match = entry
                        best_score = similarity

                if best_match:
                    # 更新统计信息
                    self.stats["cache_hits"] += 1
                    self.stats["semantic_matches"] += 1

                    logger.debug(f"缓存命中（线性搜索，分数={best_score:.3f}）: {query[:30]}...")
                    return best_match

            # 没有找到匹配项
            self.stats["cache_misses"] += 1
            return None

    def put(
        self,
        query: str,
        response: str,
        model: Optional[str] = None,
        token_count: int = 0,
        metadata: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
    ) -> str:
        """
        将查询和响应添加到缓存

        Args:
            query: 查询文本
            response: AI响应
            model: 模型名称
            token_count: 响应使用的token数量
            metadata: 额外元数据
            context: 查询上下文
            tags: 标签列表

        Returns:
            缓存键
        """
        # 计算查询嵌入
        embedding = self._compute_embedding(query)

        # 准备标签集合
        tag_set = set(tags) if tags else set()

        # 创建缓存条目
        entry = CacheEntry(
            query=query,
            response=response,
            embedding=embedding,
            metadata=metadata or {},
            created_at=time.time(),
            model=model or "",
            token_count=token_count,
            tags=tag_set,
            query_context=context or {},
        )

        # 计算缓存键
        key = self._compute_key(query, context)

        with self.lock:
            # 添加到缓存
            self.entries[key] = entry

            # 添加到向量索引
            if self.use_index and self.index is not None and embedding is not None:
                try:
                    # 准备向量
                    vector = np.array([embedding]).astype("float32")

                    # 规范化向量
                    faiss.normalize_L2(vector)

                    # 添加到索引
                    self.index.add(vector)

                    # 更新键到ID的映射
                    self.key_to_id[key] = self.index.ntotal - 1

                except Exception as e:
                    logger.error(f"添加向量到索引失败: {e}")

            # 如果超过最大条目数，移除最旧的条目
            if len(self.entries) > self.max_entries:
                oldest_key = min(self.entries.keys(), key=lambda k: self.entries[k].created_at)

                # 从索引中删除
                if self.use_index and self.index is not None and oldest_key in self.key_to_id:
                    # FAISS不支持单独删除，这里简单地重建索引
                    if len(self.entries) % 100 == 0:  # 每删除100个条目重建一次索引
                        del self.entries[oldest_key]
                        self._rebuild_index()
                    else:
                        # 否则只从字典中删除，定期重建索引
                        del self.entries[oldest_key]
                        if oldest_key in self.key_to_id:
                            del self.key_to_id[oldest_key]
                else:
                    # 如果没有使用索引，直接从字典中删除
                    del self.entries[oldest_key]

            # 保存缓存
            if self.auto_save:
                self._save_cache()

            logger.debug(f"已添加缓存: {query[:30]}...")
            return key

    def update(
        self,
        key: str,
        response: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
    ) -> bool:
        """
        更新现有缓存条目

        Args:
            key: 缓存键
            response: 新的响应内容（可选）
            metadata: 新的元数据（可选）
            tags: 新的标签列表（可选）

        Returns:
            更新是否成功
        """
        with self.lock:
            if key not in self.entries:
                logger.warning(f"尝试更新不存在的缓存条目: {key}")
                return False

            entry = self.entries[key]

            # 更新响应
            if response is not None:
                entry.response = response

            # 更新元数据
            if metadata is not None:
                entry.metadata.update(metadata)

            # 更新标签
            if tags is not None:
                entry.tags = set(tags)

            # 保存缓存
            if self.auto_save:
                self._save_cache()

            logger.debug(f"已更新缓存条目: {key}")
            return True

    def add_tags(self, key: str, tags: List[str]) -> bool:
        """
        向缓存条目添加标签

        Args:
            key: 缓存键
            tags: 要添加的标签列表

        Returns:
            操作是否成功
        """
        with self.lock:
            if key not in self.entries:
                logger.warning(f"尝试向不存在的缓存条目添加标签: {key}")
                return False

            entry = self.entries[key]

            # 添加标签
            for tag in tags:
                entry.tags.add(tag)

            # 保存缓存
            if self.auto_save:
                self._save_cache()

            logger.debug(f"已向缓存条目添加标签: {key}, 标签: {', '.join(tags)}")
            return True

    def search_by_tags(self, tags: List[str], model: Optional[str] = None) -> List[CacheEntry]:
        """
        根据标签搜索缓存条目

        Args:
            tags: 标签列表（必须同时包含所有标签）
            model: 模型名称过滤（可选）

        Returns:
            匹配的缓存条目列表
        """
        tag_set = set(tags)

        with self.lock:
            results = []

            for entry in self.entries.values():
                # 检查是否包含所有标签
                if not tag_set.issubset(entry.tags):
                    continue

                # 如果指定了模型，检查模型匹配
                if model and entry.model and model != entry.model:
                    continue

                results.append(entry)

            return results

    def search_by_query(self, query_pattern: str, model: Optional[str] = None) -> List[CacheEntry]:
        """
        根据查询文本模式搜索缓存条目

        Args:
            query_pattern: 查询文本模式（使用正则表达式）
            model: 模型名称过滤（可选）

        Returns:
            匹配的缓存条目列表
        """
        try:
            pattern = re.compile(query_pattern, re.IGNORECASE)
        except re.error:
            # 如果正则表达式无效，使用简单的子字符串匹配
            logger.warning(f"无效的正则表达式: {query_pattern}，回退到简单匹配")
            pattern = None

        with self.lock:
            results = []

            for entry in self.entries.values():
                # 使用正则表达式匹配
                if pattern:
                    match = pattern.search(entry.query)
                else:
                    # 简单的子字符串匹配
                    match = query_pattern.lower() in entry.query.lower()

                if not match:
                    continue

                # 如果指定了模型，检查模型匹配
                if model and entry.model and model != entry.model:
                    continue

                results.append(entry)

            return results

    def invalidate(self, query: str, context: Optional[Dict[str, Any]] = None) -> bool:
        """
        使特定查询的缓存失效

        Args:
            query: 查询文本
            context: 查询上下文（可选）

        Returns:
            如果成功使缓存失效则为True，否则为False
        """
        key = self._compute_key(query, context)

        with self.lock:
            if key in self.entries:
                # 从索引中移除
                if self.use_index and self.index is not None and key in self.key_to_id:
                    # FAISS不支持单独删除，这里我们只从映射中删除，后续会重建索引
                    del self.key_to_id[key]

                # 从字典中移除
                del self.entries[key]

                # 保存缓存
                if self.auto_save:
                    self._save_cache()

                logger.debug(f"已使缓存失效: {query[:30]}...")
                return True

            return False

    def invalidate_by_pattern(self, query_pattern: str) -> int:
        """
        使匹配模式的所有缓存条目失效

        Args:
            query_pattern: 查询文本模式（使用正则表达式）

        Returns:
            失效的条目数量
        """
        try:
            pattern = re.compile(query_pattern, re.IGNORECASE)
        except re.error:
            logger.warning(f"无效的正则表达式: {query_pattern}")
            return 0

        with self.lock:
            # 查找匹配的键
            keys_to_remove = []

            for key, entry in self.entries.items():
                if pattern.search(entry.query):
                    keys_to_remove.append(key)

            # 删除匹配的条目
            for key in keys_to_remove:
                del self.entries[key]
                if key in self.key_to_id:
                    del self.key_to_id[key]

            count = len(keys_to_remove)

            if count > 0:
                # 重建索引
                if self.use_index and self.index is not None:
                    self._rebuild_index()

                # 保存缓存
                if self.auto_save:
                    self._save_cache()

                logger.info(f"已使 {count} 条缓存条目失效")

            return count

    def clear(self) -> None:
        """清空缓存"""
        with self.lock:
            self.entries.clear()
            self.key_to_id.clear()

            # 重置索引
            if self.use_index:
                self.index = faiss.IndexFlatIP(self.vector_dimension)

            # 重置统计信息
            self.stats = {
                "total_queries": 0,
                "cache_hits": 0,
                "cache_misses": 0,
                "exact_matches": 0,
                "semantic_matches": 0,
                "last_cleanup": time.time(),
            }

            # 保存缓存
            if self.auto_save:
                self._save_cache()

            logger.info("已清空缓存")

    def get_stats(self) -> Dict[str, Any]:
        """
        获取缓存统计信息

        Returns:
            统计信息字典
        """
        with self.lock:
            # 基本统计
            stats = self.stats.copy()

            # 缓存命中率
            if stats["total_queries"] > 0:
                stats["hit_rate"] = stats["cache_hits"] / stats["total_queries"]
            else:
                stats["hit_rate"] = 0.0

            # 计算缓存大小
            stats["total_entries"] = len(self.entries)
            stats["max_entries"] = self.max_entries
            stats["utilization"] = (
                len(self.entries) / self.max_entries if self.max_entries > 0 else 0
            )

            # 计算模型分布
            model_distribution = {}
            for entry in self.entries.values():
                model = entry.model or "unknown"
                if model in model_distribution:
                    model_distribution[model] += 1
                else:
                    model_distribution[model] = 1

            stats["model_distribution"] = model_distribution

            # 计算各模型的token用量
            token_usage = {}
            for entry in self.entries.values():
                model = entry.model or "unknown"
                if model in token_usage:
                    token_usage[model] += entry.token_count
                else:
                    token_usage[model] = entry.token_count

            stats["token_usage"] = token_usage

            # 计算缓存年龄
            if self.entries:
                now = time.time()
                ages = [now - entry.created_at for entry in self.entries.values()]
                stats["age_stats"] = {
                    "newest": min(ages),
                    "oldest": max(ages),
                    "average": sum(ages) / len(ages),
                }
            else:
                stats["age_stats"] = {"newest": 0, "oldest": 0, "average": 0}

            # 标签统计
            tag_counts = {}
            for entry in self.entries.values():
                for tag in entry.tags:
                    if tag in tag_counts:
                        tag_counts[tag] += 1
                    else:
                        tag_counts[tag] = 1

            stats["tag_counts"] = tag_counts

            # 配置信息
            stats["config"] = {
                "similarity_threshold": self.similarity_threshold,
                "similarity_method": self.similarity_method.value,
                "ttl": self.ttl,
                "use_index": self.use_index,
                "embedding_model": self.embedding_model_name if self.embedding_model else None,
                "vector_dimension": self.vector_dimension,
                "auto_save": self.auto_save,
            }

            return stats

    # ========== P0-T4.3: 安全分析缓存优化 ==========

    def compute_security_cache_key(
        self,
        apk_hash: str,
        analysis_type: Union[str, SecurityAnalysisType],
        analysis_level: str = "standard",
        **kwargs: Any,
    ) -> str:
        """
        计算安全分析专用缓存键 (P0-T4.3)

        Args:
            apk_hash: APK文件哈希
            analysis_type: 分析类型
            analysis_level: 分析级别

        Returns:
            安全缓存键
        """
        if isinstance(analysis_type, str):
            try:
                analysis_type = SecurityAnalysisType(analysis_type)
            except ValueError:
                analysis_type = SecurityAnalysisType.VULNERABILITY_SCAN

        security_key = SecurityCacheKey(
            apk_hash=apk_hash,
            analysis_type=analysis_type,
            analysis_level=analysis_level,
            model_version=kwargs.get("model_version", ""),
            masvs_version=kwargs.get("masvs_version", "2.1"),
        )

        return security_key.to_cache_key()

    def get_security_analysis(
        self,
        apk_hash: str,
        analysis_type: Union[str, SecurityAnalysisType],
        query: str,
        context: Optional[Dict[str, Any]] = None,
        model: Optional[str] = None,
        analysis_level: str = "standard",
    ) -> Optional[CacheEntry]:
        """
        获取安全分析缓存结果 (P0-T4.3)

        优先使用APK哈希+分析类型精确匹配
        如果未命中，回退到语义匹配

        Args:
            apk_hash: APK文件哈希
            analysis_type: 分析类型
            query: 查询文本
            context: 查询上下文
            model: 模型名称
            analysis_level: 分析级别

        Returns:
            缓存条目
        """
        # 1. 尝试精确匹配（APK哈希+分析类型）
        security_key = self.compute_security_cache_key(apk_hash, analysis_type, analysis_level)

        with self.lock:
            # 检查精确匹配
            if security_key in self.entries:
                entry = self.entries[security_key]

                # 验证模型匹配
                if model and entry.model and model != entry.model:
                    logger.debug(f"安全缓存模型不匹配: {model} vs {entry.model}")
                else:
                    self.stats["cache_hits"] += 1
                    self.stats["exact_matches"] += 1
                    logger.info(f"安全缓存命中（精确）: {security_key}")
                    return entry

        # 2. 回退到语义匹配
        enhanced_context = context or {}
        enhanced_context.update(
            {
                "apk_hash": apk_hash,
                "analysis_type": (
                    analysis_type.value
                    if isinstance(analysis_type, SecurityAnalysisType)
                    else analysis_type
                ),
                "analysis_level": analysis_level,
            }
        )

        return self.get(query, model=model, context=enhanced_context)

    def put_security_analysis(
        self,
        apk_hash: str,
        analysis_type: Union[str, SecurityAnalysisType],
        query: str,
        response: str,
        findings: Optional[List[Dict[str, Any]]] = None,
        model: Optional[str] = None,
        token_count: int = 0,
        analysis_level: str = "standard",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        存储安全分析缓存结果 (P0-T4.3)

        使用复合键存储，支持精确和语义双重匹配

        Args:
            apk_hash: APK文件哈希
            analysis_type: 分析类型
            query: 查询文本
            response: AI响应
            findings: 安全发现列表
            model: 模型名称
            token_count: Token数量
            analysis_level: 分析级别
            metadata: 元数据

        Returns:
            缓存键
        """
        # 构建安全缓存键
        security_key = self.compute_security_cache_key(apk_hash, analysis_type, analysis_level)

        # 增强元数据
        enhanced_metadata = metadata or {}
        enhanced_metadata.update(
            {
                "apk_hash": apk_hash,
                "analysis_type": (
                    analysis_type.value
                    if isinstance(analysis_type, SecurityAnalysisType)
                    else analysis_type
                ),
                "analysis_level": analysis_level,
                "findings_count": len(findings) if findings else 0,
                "security_cache_version": "1.0",
            }
        )

        # 提取安全发现的摘要信息
        if findings:
            severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
            cwe_ids = set()

            for finding in findings:
                severity = finding.get("severity", "info").lower()
                if severity in severity_counts:
                    severity_counts[severity] += 1

                cwe_id = finding.get("cwe_id")
                if cwe_id:
                    cwe_ids.add(cwe_id)

            enhanced_metadata["severity_summary"] = severity_counts
            enhanced_metadata["cwe_ids"] = list(cwe_ids)

        # 构建上下文
        context = {
            "apk_hash": apk_hash,
            "analysis_type": (
                analysis_type.value
                if isinstance(analysis_type, SecurityAnalysisType)
                else analysis_type
            ),
            "analysis_level": analysis_level,
            "security_key": security_key,
        }

        # 计算嵌入
        embedding = self._compute_embedding(query)

        # 创建缓存条目
        entry = CacheEntry(
            query=query,
            response=response,
            embedding=embedding,
            metadata=enhanced_metadata,
            created_at=time.time(),
            model=model or "",
            token_count=token_count,
            tags={
                "security",
                (
                    analysis_type.value
                    if isinstance(analysis_type, SecurityAnalysisType)
                    else analysis_type
                ),
            },
            query_context=context,
        )

        with self.lock:
            # 使用安全键存储
            self.entries[security_key] = entry

            # 添加到向量索引
            if self.use_index and self.index is not None and embedding is not None:
                try:
                    vector = np.array([embedding]).astype("float32")
                    faiss.normalize_L2(vector)
                    self.index.add(vector)
                    self.key_to_id[security_key] = self.index.ntotal - 1
                except Exception as e:
                    logger.error(f"添加安全分析向量到索引失败: {e}")

            # 自动保存
            if self.auto_save:
                self._save_cache()

            logger.info(f"安全分析缓存已存储: {security_key}")
            return security_key

    def _compute_security_similarity(
        self, context1: Dict[str, Any], context2: Dict[str, Any]
    ) -> float:
        """
        计算安全分析上下文相似度 (P0-T4.3)

        考虑漏洞类型、严重性级别、CWE ID等安全特定因素

        Args:
            context1: 第一个安全上下文
            context2: 第二个安全上下文

        Returns:
            相似度分数 [0, 1]
        """
        # 安全分析字段权重
        weights = {
            "apk_hash": 0.35,  # APK哈希最重要
            "analysis_type": 0.25,  # 分析类型
            "analysis_level": 0.15,  # 分析级别
            "masvs_version": 0.10,  # MASVS版本
            "severity_summary": 0.10,  # 严重性摘要
            "cwe_ids": 0.05,  # CWE ID
        }

        total_similarity = 0.0
        total_weight = 0.0

        for field, weight in weights.items():
            if field in context1 and field in context2:
                value1 = context1[field]
                value2 = context2[field]

                field_similarity = 0.0

                if field == "apk_hash":
                    # APK哈希完全匹配
                    field_similarity = 1.0 if value1 == value2 else 0.0

                elif field == "analysis_type":
                    # 分析类型匹配
                    field_similarity = 1.0 if value1 == value2 else 0.0

                elif field == "analysis_level":
                    # 分析级别相似度
                    levels = {"basic": 1, "standard": 2, "deep": 3, "comprehensive": 4}
                    level1 = levels.get(value1, 2)
                    level2 = levels.get(value2, 2)
                    field_similarity = 1.0 - abs(level1 - level2) / 3.0

                elif (
                    field == "severity_summary"
                    and isinstance(value1, dict)
                    and isinstance(value2, dict)
                ):
                    # 严重性分布相似度
                    all_keys = set(value1.keys()) | set(value2.keys())
                    if all_keys:
                        matching = sum(1 for k in all_keys if value1.get(k, 0) == value2.get(k, 0))
                        field_similarity = matching / len(all_keys)

                elif field == "cwe_ids" and isinstance(value1, list) and isinstance(value2, list):
                    # CWE ID集合相似度
                    set1 = set(value1)
                    set2 = set(value2)
                    if set1 or set2:
                        intersection = len(set1 & set2)
                        union = len(set1 | set2)
                        field_similarity = intersection / union if union > 0 else 0.0

                else:
                    # 其他字段简单比较
                    field_similarity = 1.0 if value1 == value2 else 0.0

                total_similarity += weight * field_similarity
                total_weight += weight

        return total_similarity / total_weight if total_weight > 0 else 0.0

    def preheat_security_cache(self, common_patterns: Optional[List[Dict[str, Any]]] = None) -> int:
        """
        预热安全分析缓存 (P0-T4.3)

        预加载常见漏洞模式的缓存条目，提升后续分析速度

        Args:
            common_patterns: 常见漏洞模式列表，格式:
                [{"query": "...", "response": "...", "analysis_type": "...", ...}]

        Returns:
            预热的缓存条目数量
        """
        if common_patterns is None:
            # 使用默认的常见安全分析模式
            common_patterns = self._get_default_security_patterns()

        preheated_count = 0

        for pattern in common_patterns:
            try:
                query = pattern.get("query", "")
                response = pattern.get("response", "")
                analysis_type = pattern.get("analysis_type", "vulnerability_scan")

                if not query or not response:
                    continue

                # 计算嵌入（预热时批量计算）
                embedding = self._compute_embedding(query)

                # 创建缓存条目
                entry = CacheEntry(
                    query=query,
                    response=response,
                    embedding=embedding,
                    metadata={
                        "preheated": True,
                        "pattern_type": pattern.get("pattern_type", "common"),
                        "security_cache_version": "1.0",
                    },
                    created_at=time.time(),
                    model=pattern.get("model", "preheated"),
                    token_count=0,
                    tags={"security", "preheated", analysis_type},
                    query_context={"analysis_type": analysis_type, "preheated": True},
                )

                # 存储
                key = self._compute_key(query, {"analysis_type": analysis_type, "preheated": True})

                with self.lock:
                    self.entries[key] = entry

                    if self.use_index and self.index is not None and embedding is not None:
                        try:
                            vector = np.array([embedding]).astype("float32")
                            faiss.normalize_L2(vector)
                            self.index.add(vector)
                            self.key_to_id[key] = self.index.ntotal - 1
                        except Exception as e:
                            logger.warning(f"预热向量添加失败: {e}")

                preheated_count += 1

            except Exception as e:
                logger.warning(f"预热缓存条目失败: {e}")
                continue

        # 保存
        if self.auto_save and preheated_count > 0:
            self._save_cache()

        logger.info(f"安全缓存预热完成: {preheated_count} 条目")
        return preheated_count

    def _get_default_security_patterns(self) -> List[Dict[str, Any]]:
        """
        获取默认安全分析模式 (P0-T4.3)

        Returns:
            常见安全分析模式列表
        """
        return [
            # MASVS合规检测模式
            {
                "query": "分析APK是否符合MASVS 2.1安全标准",
                "response": "MASVS合规检测需要验证以下类别: MASVS-STORAGE(数据存储), MASVS-CRYPTO(加密), MASVS-AUTH(认证), MASVS-NETWORK(网络通信), MASVS-PLATFORM(平台交互), MASVS-CODE(代码质量), MASVS-RESILIENCE(弹性)。",
                "analysis_type": "masvs_compliance",
                "pattern_type": "masvs",
            },
            # Play Integrity检测模式
            {
                "query": "检测APK中的Play Integrity API实现安全性",
                "response": "Play Integrity检测需要验证: 1) API调用是否使用nonce防重放 2) 是否存在服务端验证 3) verdict解析是否安全 4) 是否有降级绕过漏洞。",
                "analysis_type": "play_integrity",
                "pattern_type": "play_integrity",
            },
            # Root检测绕过模式
            {
                "query": "分析APK的Root检测机制及绕过可能性",
                "response": "Root检测分析需要检查: 1) 检测方法(文件检查/属性检查/命令执行) 2) 检测位置(Java层/Native层) 3) 绕过难度评估 4) Frida/Xposed hook点。",
                "analysis_type": "root_detection",
                "pattern_type": "root_detection",
            },
            # SQL注入检测模式
            {
                "query": "检测APK中的SQL注入漏洞",
                "response": "SQL注入检测需要分析: 1) rawQuery/execSQL调用 2) ContentProvider查询 3) 参数化查询使用情况 4) 用户输入验证。常见CWE: CWE-89。",
                "analysis_type": "vulnerability_scan",
                "pattern_type": "sql_injection",
            },
            # 不安全存储检测模式
            {
                "query": "检测APK中的不安全数据存储问题",
                "response": "不安全存储检测需要分析: 1) SharedPreferences明文存储 2) 外部存储敏感数据 3) 数据库加密情况 4) 日志敏感信息泄露。常见CWE: CWE-312, CWE-532。",
                "analysis_type": "vulnerability_scan",
                "pattern_type": "insecure_storage",
            },
            # 硬编码密钥检测模式
            {
                "query": "检测APK中的硬编码密钥和凭据",
                "response": "硬编码检测需要分析: 1) API密钥 2) 加密密钥 3) 数据库凭据 4) 服务账户密钥。常见CWE: CWE-798, CWE-321。",
                "analysis_type": "vulnerability_scan",
                "pattern_type": "hardcoded_secrets",
            },
            # 加密分析模式
            {
                "query": "分析APK的加密实现安全性",
                "response": "加密分析需要检查: 1) 算法选择(AES/DES/RSA) 2) 密钥管理 3) IV/Nonce使用 4) 模式选择(CBC/GCM/ECB)。常见CWE: CWE-327, CWE-328。",
                "analysis_type": "crypto_analysis",
                "pattern_type": "crypto",
            },
            # 网络安全分析模式
            {
                "query": "分析APK的网络通信安全性",
                "response": "网络安全分析需要检查: 1) HTTPS使用情况 2) 证书验证 3) 证书固定 4) 明文传输敏感数据。常见CWE: CWE-295, CWE-319。",
                "analysis_type": "network_security",
                "pattern_type": "network",
            },
        ]

    def get_security_cache_stats(self) -> Dict[str, Any]:
        """
        获取安全分析缓存统计信息 (P0-T4.3)

        Returns:
            安全缓存统计
        """
        with self.lock:
            stats = {
                "total_security_entries": 0,
                "preheated_entries": 0,
                "analysis_type_distribution": {},
                "severity_distribution": {
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "info": 0,
                },
                "cwe_coverage": set(),
                "cache_efficiency": {"security_hits": 0, "security_misses": 0},
            }

            for entry in self.entries.values():
                if "security" in entry.tags:
                    stats["total_security_entries"] += 1

                    if entry.metadata.get("preheated"):
                        stats["preheated_entries"] += 1

                    # 分析类型分布
                    analysis_type = entry.query_context.get("analysis_type", "unknown")
                    stats["analysis_type_distribution"][analysis_type] = (
                        stats["analysis_type_distribution"].get(analysis_type, 0) + 1
                    )

                    # 严重性分布
                    severity_summary = entry.metadata.get("severity_summary", {})
                    for severity, count in severity_summary.items():
                        if severity in stats["severity_distribution"]:
                            stats["severity_distribution"][severity] += count

                    # CWE覆盖
                    cwe_ids = entry.metadata.get("cwe_ids", [])
                    stats["cwe_coverage"].update(cwe_ids)

            # 转换set为list
            stats["cwe_coverage"] = list(stats["cwe_coverage"])
            stats["unique_cwe_count"] = len(stats["cwe_coverage"])

            return stats

    def invalidate_by_apk_hash(self, apk_hash: str) -> int:
        """
        根据APK哈希使缓存失效 (P0-T4.3)

        当APK文件更新时，使所有相关缓存失效

        Args:
            apk_hash: APK文件哈希

        Returns:
            失效的条目数量
        """
        with self.lock:
            keys_to_remove = []

            for key, entry in self.entries.items():
                # 检查安全缓存键前缀
                if key.startswith(f"sec:{apk_hash[:16]}"):
                    keys_to_remove.append(key)
                    continue

                # 检查上下文中的APK哈希
                if entry.query_context.get("apk_hash") == apk_hash:
                    keys_to_remove.append(key)
                    continue

                # 检查元数据中的APK哈希
                if entry.metadata.get("apk_hash") == apk_hash:
                    keys_to_remove.append(key)

            # 删除条目
            for key in keys_to_remove:
                del self.entries[key]
                if key in self.key_to_id:
                    del self.key_to_id[key]

            count = len(keys_to_remove)

            if count > 0:
                # 重建索引
                if self.use_index and self.index is not None:
                    self._rebuild_index()

                # 保存
                if self.auto_save:
                    self._save_cache()

                logger.info(f"已使APK {apk_hash[:16]}... 的 {count} 条缓存失效")

            return count
