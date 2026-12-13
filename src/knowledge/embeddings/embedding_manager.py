"""
嵌入管理器
--------

管理文本嵌入生成，支持多种模型和源。
"""

import enum
import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np
from sentence_transformers import SentenceTransformer

from src.infrastructure.ai_clients.providers import get_provider


# 配置日志
logger = logging.getLogger(__name__)


class EmbeddingModel(enum.Enum):
    """嵌入模型类型"""

    MINILM = "all-MiniLM-L6-v2"  # 轻量级通用嵌入
    MPNET = "all-mpnet-base-v2"  # 较大的通用嵌入
    E5_SMALL = "e5-small-v2"  # E5小模型
    E5_LARGE = "e5-large-v2"  # E5大模型
    OPENAI_ADA = "text-embedding-3-small"  # OpenAI Ada嵌入
    OPENAI_LARGE = "text-embedding-3-large"  # OpenAI大型嵌入
    CUSTOM = "custom"  # 自定义模型


class EmbeddingSource(enum.Enum):
    """嵌入数据源"""

    LOCAL = "local"  # 本地模型
    OPENAI = "openai"  # OpenAI API
    OLLAMA = "ollama"  # Ollama本地服务
    CUSTOM = "custom"  # 自定义源


class EmbeddingManager:
    """嵌入管理器，负责生成和管理文本嵌入"""

    def __init__(
        self,
        model_name: str = "all-MiniLM-L6-v2",
        model_source: EmbeddingSource = EmbeddingSource.LOCAL,
        cache_dir: Optional[str] = None,
        max_workers: int = 4,
    ):
        """
        初始化嵌入管理器

        Args:
            model_name: 模型名称
            model_source: 模型源
            cache_dir: 模型缓存目录
            max_workers: 并行工作线程数
        """
        self.model_name = model_name
        self.model_source = model_source
        self.cache_dir = cache_dir
        self.max_workers = max_workers

        # 初始化模型
        self.model = None
        self._init_model()

        # 创建线程池
        self.executor = ThreadPoolExecutor(max_workers=max_workers)

        # 缓存最近的嵌入
        self.embedding_cache = {}
        self.max_cache_size = 1000

    def embed_text(self, text: str) -> List[float]:
        """
        生成单个文本的嵌入向量

        Args:
            text: 要嵌入的文本

        Returns:
            嵌入向量
        """
        # 检查缓存
        if text in self.embedding_cache:
            return self.embedding_cache[text]

        try:
            # 根据源选择嵌入方法
            if self.model_source == EmbeddingSource.LOCAL:
                embedding = self._embed_with_local(text)
            elif self.model_source == EmbeddingSource.OPENAI:
                embedding = self._embed_with_openai([text])[0]
            elif self.model_source == EmbeddingSource.OLLAMA:
                embedding = self._embed_with_ollama([text])[0]
            else:
                raise ValueError(f"不支持的嵌入源: {self.model_source}")

            # 更新缓存
            self._update_cache(text, embedding)

            return embedding

        except Exception as e:
            logger.error(f"生成嵌入失败: {e}")
            # 返回空向量作为后备
            return []

    def embed_texts(self, texts: List[str], batch_size: int = 32) -> List[List[float]]:
        """
        批量生成文本嵌入向量

        Args:
            texts: 要嵌入的文本列表
            batch_size: 批处理大小

        Returns:
            嵌入向量列表
        """
        # 检查空列表
        if not texts:
            return []

        # 检查缓存，找出未缓存的文本
        uncached_texts = []
        uncached_indices = []
        cached_embeddings = {}

        for i, text in enumerate(texts):
            if text in self.embedding_cache:
                cached_embeddings[i] = self.embedding_cache[text]
            else:
                uncached_texts.append(text)
                uncached_indices.append(i)

        # 如果全部命中缓存，直接返回
        if not uncached_texts:
            return [cached_embeddings[i] for i in range(len(texts))]

        try:
            # 根据源选择批量嵌入方法
            if self.model_source == EmbeddingSource.LOCAL:
                # 本地模型按批次处理
                new_embeddings = []
                for i in range(0, len(uncached_texts), batch_size):
                    batch = uncached_texts[i : i + batch_size]
                    batch_embeddings = self._embed_with_local_batch(batch)
                    new_embeddings.extend(batch_embeddings)
            elif self.model_source == EmbeddingSource.OPENAI:
                # OpenAI API
                new_embeddings = self._embed_with_openai(uncached_texts)
            elif self.model_source == EmbeddingSource.OLLAMA:
                # Ollama API
                new_embeddings = self._embed_with_ollama(uncached_texts)
            else:
                raise ValueError(f"不支持的嵌入源: {self.model_source}")

            # 更新缓存
            for text, embedding in zip(uncached_texts, new_embeddings):
                self._update_cache(text, embedding)

            # 合并结果
            result = [None] * len(texts)

            # 填充缓存的嵌入
            for idx, embedding in cached_embeddings.items():
                result[idx] = embedding

            # 填充新生成的嵌入
            for i, embedding in zip(uncached_indices, new_embeddings):
                result[i] = embedding

            return result

        except Exception as e:
            logger.error(f"批量生成嵌入失败: {e}")
            # 返回空向量列表作为后备
            return [[] for _ in range(len(texts))]

    def embed_texts_async(self, texts: List[str], batch_size: int = 32) -> List[List[float]]:
        """
        异步批量生成文本嵌入向量

        Args:
            texts: 要嵌入的文本列表
            batch_size: 批处理大小

        Returns:
            嵌入向量列表的Future对象
        """
        return self.executor.submit(self.embed_texts, texts, batch_size)

    def change_model(self, model_name: str, model_source: EmbeddingSource) -> bool:
        """
        更改嵌入模型

        Args:
            model_name: 新模型名称
            model_source: 新模型源

        Returns:
            是否成功更改
        """
        try:
            # 保存当前参数
            old_model_name = self.model_name
            old_model_source = self.model_source

            # 更新参数
            self.model_name = model_name
            self.model_source = model_source

            # 重新初始化模型
            self._init_model()

            # 清空缓存
            self.embedding_cache.clear()

            logger.info(
                f"更改嵌入模型: {old_model_name} ({old_model_source.value}) -> {model_name} ({model_source.value})"
            )
            return True

        except Exception as e:
            logger.error(f"更改嵌入模型失败: {e}")
            return False

    def get_model_info(self) -> Dict[str, Any]:
        """
        获取当前模型信息

        Returns:
            模型信息字典
        """
        info = {
            "model_name": self.model_name,
            "model_source": self.model_source.value,
            "cache_size": len(self.embedding_cache),
            "cache_limit": self.max_cache_size,
        }

        # 添加模型特定信息
        if self.model_source == EmbeddingSource.LOCAL and hasattr(
            self.model, "get_sentence_embedding_dimension"
        ):
            info["embedding_dimension"] = self.model.get_sentence_embedding_dimension()

        return info

    def _init_model(self) -> None:
        """初始化嵌入模型"""
        try:
            if self.model_source == EmbeddingSource.LOCAL:
                # 初始化本地Sentence Transformer模型
                self.model = SentenceTransformer(self.model_name, cache_folder=self.cache_dir)
                logger.info(f"已加载本地嵌入模型: {self.model_name}")
            elif self.model_source == EmbeddingSource.OPENAI:
                # 检查OpenAI API密钥
                if not os.getenv("OPENAI_API_KEY"):
                    logger.warning("未设置OPENAI_API_KEY环境变量")
                logger.info(f"使用OpenAI嵌入: {self.model_name}")
            elif self.model_source == EmbeddingSource.OLLAMA:
                # 检查Ollama URL
                if not os.getenv("OLLAMA_URL"):
                    logger.warning("未设置OLLAMA_URL环境变量")
                logger.info(f"使用Ollama嵌入: {self.model_name}")
            else:
                raise ValueError(f"不支持的嵌入源: {self.model_source}")
        except Exception as e:
            logger.error(f"初始化嵌入模型失败: {e}")
            # 尝试使用轻量级默认模型作为后备
            if self.model_source == EmbeddingSource.LOCAL:
                try:
                    self.model = SentenceTransformer("all-MiniLM-L6-v2")
                    logger.info("已加载后备嵌入模型: all-MiniLM-L6-v2")
                except Exception:
                    pass

    def _embed_with_local(self, text: str) -> List[float]:
        """使用本地模型生成嵌入"""
        if self.model is None:
            raise ValueError("本地嵌入模型未初始化")

        # 生成嵌入
        embedding = self.model.encode(text, convert_to_numpy=True)

        # 确保嵌入是可序列化的标准列表
        return embedding.tolist()

    def _embed_with_local_batch(self, texts: List[str]) -> List[List[float]]:
        """使用本地模型批量生成嵌入"""
        if self.model is None:
            raise ValueError("本地嵌入模型未初始化")

        # 批量生成嵌入
        embeddings = self.model.encode(texts, convert_to_numpy=True)

        # 确保嵌入是可序列化的标准列表
        return embeddings.tolist()

    def _embed_with_openai(self, texts: List[str]) -> List[List[float]]:
        """使用OpenAI API生成嵌入"""
        # 获取OpenAI提供者
        provider = get_provider("openai")

        # 生成嵌入
        embeddings = provider.get_embeddings(texts, model=self.model_name)

        return embeddings

    def _embed_with_ollama(self, texts: List[str]) -> List[List[float]]:
        """使用Ollama API生成嵌入"""
        # 获取Ollama提供者
        provider = get_provider("ollama")

        # 生成嵌入
        embeddings = provider.get_embeddings(texts, model=self.model_name)

        return embeddings

    def _update_cache(self, text: str, embedding: List[float]) -> None:
        """更新嵌入缓存"""
        # 添加到缓存
        self.embedding_cache[text] = embedding

        # 检查缓存大小
        if len(self.embedding_cache) > self.max_cache_size:
            # 删除一个随机键（简单策略）
            key_to_remove = next(iter(self.embedding_cache))
            del self.embedding_cache[key_to_remove]
