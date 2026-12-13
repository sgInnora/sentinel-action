"""
多模态存储管理器
管理不同类型内容的存储、索引和检索功能。
"""

import datetime
import hashlib
import json
import logging
import os
import shutil
from dataclasses import asdict
from typing import Any, BinaryIO, Dict, List, Optional, Set, Tuple, Union

import numpy as np

from .audio_processor import AudioFeatures, AudioProcessor
from .content_types import (
    AudioMetadata,
    BinaryMetadata,
    CodeMetadata,
    ContentType,
    GraphMetadata,
    ImageMetadata,
    MetadataSchema,
    MixedContentMetadata,
    TextMetadata,
    create_metadata,
)
from .image_processor import ImageFeatures, ImageProcessor


# 设置日志
logger = logging.getLogger(__name__)


class MultimodalStorageManager:
    """多模态存储管理器类"""

    def __init__(self, storage_path: str, embedding_dim: int = 768, use_gpu: bool = False) -> None:
        """
        初始化多模态存储管理器

        Args:
            storage_path: 存储路径
            embedding_dim: 嵌入向量维度
            use_gpu: 是否使用GPU加速
        """
        self.storage_path = storage_path
        self.embedding_dim = embedding_dim
        self.use_gpu = use_gpu

        # 创建存储目录
        self.content_dir = os.path.join(storage_path, "content")
        self.metadata_dir = os.path.join(storage_path, "metadata")
        self.embeddings_dir = os.path.join(storage_path, "embeddings")
        self.index_dir = os.path.join(storage_path, "index")
        self.cache_dir = os.path.join(storage_path, "cache")

        self._create_directories()

        # 初始化处理器
        self.image_processor = ImageProcessor(
            embedding_dim=embedding_dim,
            cache_dir=os.path.join(self.cache_dir, "image"),
            use_gpu=use_gpu,
        )

        self.audio_processor = AudioProcessor(
            embedding_dim=embedding_dim,
            cache_dir=os.path.join(self.cache_dir, "audio"),
            use_gpu=use_gpu,
        )

        # 加载索引
        self._load_index()

        logger.info(f"初始化多模态存储管理器，存储路径: {storage_path}")

    def add_text(
        self, text: str, metadata: Optional[Dict[str, Any]] = None, content_id: Optional[str] = None
    ) -> str:
        """
        添加文本内容

        Args:
            text: 文本内容
            metadata: 元数据（可选）
            content_id: 内容ID（可选，如未提供将自动生成）

        Returns:
            内容ID
        """
        # 生成内容ID（如果未提供）
        if not content_id:
            content_id = f"text_{self._generate_id(text)}"

        # 创建元数据
        meta_dict = metadata or {}

        # 添加文本特定元数据
        if "word_count" not in meta_dict:
            meta_dict["word_count"] = len(text.split())

        text_metadata = create_metadata(content_type=ContentType.TEXT, id=content_id, **meta_dict)

        # 存储内容
        self._save_content(content_id, text.encode("utf-8"), ContentType.TEXT)

        # 存储元数据
        self._save_metadata(content_id, text_metadata)

        # 创建嵌入向量
        embedding = self._generate_text_embedding(text)

        # 存储嵌入向量
        self._save_embedding(content_id, embedding)

        # 更新索引
        self._index[content_id] = {
            "type": ContentType.TEXT.value,
            "created_at": datetime.datetime.now().isoformat(),
            "word_count": meta_dict.get("word_count", 0),
        }
        self._save_index()

        return content_id

    def add_image(
        self,
        image_data: Union[str, bytes, BinaryIO],
        metadata: Optional[Dict[str, Any]] = None,
        content_id: Optional[str] = None,
    ) -> str:
        """
        添加图像内容

        Args:
            image_data: 图像数据（文件路径、字节数据或文件对象）
            metadata: 元数据（可选）
            content_id: 内容ID（可选，如未提供将自动生成）

        Returns:
            内容ID
        """
        # 处理图像
        image_metadata, image_features = self.image_processor.process_image(image_data, metadata)

        # 使用生成的ID或提供的ID
        content_id = content_id or image_metadata.id

        # 如果是文件路径，读取内容
        if isinstance(image_data, str) and os.path.exists(image_data):
            with open(image_data, "rb") as f:
                content = f.read()
        elif isinstance(image_data, bytes):
            content = image_data
        elif hasattr(image_data, "read"):
            content = image_data.read()
        else:
            raise ValueError("不支持的图像数据格式")

        # 存储内容
        self._save_content(content_id, content, ContentType.IMAGE)

        # 存储元数据
        self._save_metadata(content_id, image_metadata)

        # 存储嵌入向量
        self._save_embedding(content_id, image_features.embedding)

        # 更新索引
        self._index[content_id] = {
            "type": ContentType.IMAGE.value,
            "created_at": datetime.datetime.now().isoformat(),
            "width": getattr(image_metadata, "width", None),
            "height": getattr(image_metadata, "height", None),
            "format": getattr(image_metadata, "format", None),
        }
        self._save_index()

        return content_id

    def add_audio(
        self,
        audio_data: Union[str, bytes, BinaryIO, np.ndarray],
        metadata: Optional[Dict[str, Any]] = None,
        sample_rate: Optional[int] = None,
        content_id: Optional[str] = None,
    ) -> str:
        """
        添加音频内容

        Args:
            audio_data: 音频数据（文件路径、字节数据、文件对象或NumPy数组）
            metadata: 元数据（可选）
            sample_rate: 采样率（当audio_data是NumPy数组时必须提供）
            content_id: 内容ID（可选，如未提供将自动生成）

        Returns:
            内容ID
        """
        # 处理音频
        audio_metadata, audio_features = self.audio_processor.process_audio(
            audio_data, metadata, sample_rate
        )

        # 使用生成的ID或提供的ID
        content_id = content_id or audio_metadata.id

        # 如果是文件路径，读取内容
        if isinstance(audio_data, str) and os.path.exists(audio_data):
            with open(audio_data, "rb") as f:
                content = f.read()
        elif isinstance(audio_data, bytes):
            content = audio_data
        elif hasattr(audio_data, "read"):
            content = audio_data.read()
        elif isinstance(audio_data, np.ndarray):
            # 如果是NumPy数组，保存为.npy文件
            content = audio_data.tobytes()
        else:
            raise ValueError("不支持的音频数据格式")

        # 存储内容
        self._save_content(content_id, content, ContentType.AUDIO)

        # 存储元数据
        self._save_metadata(content_id, audio_metadata)

        # 存储嵌入向量
        self._save_embedding(content_id, audio_features.embedding)

        # 更新索引
        self._index[content_id] = {
            "type": ContentType.AUDIO.value,
            "created_at": datetime.datetime.now().isoformat(),
            "duration": getattr(audio_metadata, "duration", None),
            "sample_rate": getattr(audio_metadata, "sample_rate", None),
            "channels": getattr(audio_metadata, "channels", None),
        }
        self._save_index()

        return content_id

    def add_binary(
        self,
        binary_data: Union[str, bytes, BinaryIO],
        metadata: Optional[Dict[str, Any]] = None,
        content_id: Optional[str] = None,
    ) -> str:
        """
        添加二进制内容

        Args:
            binary_data: 二进制数据（文件路径、字节数据或文件对象）
            metadata: 元数据（可选）
            content_id: 内容ID（可选，如未提供将自动生成）

        Returns:
            内容ID
        """
        # 读取二进制数据
        if isinstance(binary_data, str) and os.path.exists(binary_data):
            with open(binary_data, "rb") as f:
                content = f.read()
        elif isinstance(binary_data, bytes):
            content = binary_data
        elif hasattr(binary_data, "read"):
            content = binary_data.read()
        else:
            raise ValueError("不支持的二进制数据格式")

        # 生成内容ID（如果未提供）
        if not content_id:
            content_id = f"bin_{self._generate_id(content)}"

        # 创建元数据
        meta_dict = metadata or {}

        # 添加二进制特定元数据
        if "size" not in meta_dict:
            meta_dict["size"] = len(content)

        if "hash_md5" not in meta_dict:
            meta_dict["hash_md5"] = hashlib.md5(content, usedforsecurity=False).hexdigest()

        if "hash_sha256" not in meta_dict:
            meta_dict["hash_sha256"] = hashlib.sha256(content).hexdigest()

        binary_metadata = create_metadata(
            content_type=ContentType.BINARY, id=content_id, **meta_dict
        )

        # 存储内容
        self._save_content(content_id, content, ContentType.BINARY)

        # 存储元数据
        self._save_metadata(content_id, binary_metadata)

        # 创建嵌入向量
        embedding = self._generate_binary_embedding(content)

        # 存储嵌入向量
        self._save_embedding(content_id, embedding)

        # 更新索引
        self._index[content_id] = {
            "type": ContentType.BINARY.value,
            "created_at": datetime.datetime.now().isoformat(),
            "size": meta_dict.get("size", 0),
            "hash_md5": meta_dict.get("hash_md5"),
            "file_type": meta_dict.get("file_type"),
        }
        self._save_index()

        return content_id

    def add_code(
        self, code: str, metadata: Optional[Dict[str, Any]] = None, content_id: Optional[str] = None
    ) -> str:
        """
        添加代码内容

        Args:
            code: 代码内容
            metadata: 元数据（可选）
            content_id: 内容ID（可选，如未提供将自动生成）

        Returns:
            内容ID
        """
        # 生成内容ID（如果未提供）
        if not content_id:
            content_id = f"code_{self._generate_id(code)}"

        # 创建元数据
        meta_dict = metadata or {}

        # 添加代码特定元数据
        if "line_count" not in meta_dict:
            meta_dict["line_count"] = code.count("\n") + 1

        code_metadata = create_metadata(content_type=ContentType.CODE, id=content_id, **meta_dict)

        # 存储内容
        self._save_content(content_id, code.encode("utf-8"), ContentType.CODE)

        # 存储元数据
        self._save_metadata(content_id, code_metadata)

        # 创建嵌入向量
        embedding = self._generate_code_embedding(code)

        # 存储嵌入向量
        self._save_embedding(content_id, embedding)

        # 更新索引
        self._index[content_id] = {
            "type": ContentType.CODE.value,
            "created_at": datetime.datetime.now().isoformat(),
            "line_count": meta_dict.get("line_count", 0),
            "language": meta_dict.get("language"),
        }
        self._save_index()

        return content_id

    def add_graph(
        self,
        graph_data: Union[str, Dict[str, Any]],
        metadata: Optional[Dict[str, Any]] = None,
        content_id: Optional[str] = None,
    ) -> str:
        """
        添加图形内容（流程图、调用图、控制流图等）

        Args:
            graph_data: 图形数据（JSON字符串或字典）
            metadata: 元数据（可选）
            content_id: 内容ID（可选，如未提供将自动生成）

        Returns:
            内容ID
        """
        # 转换图形数据为JSON字符串
        if isinstance(graph_data, dict):
            graph_json = json.dumps(graph_data)
        elif isinstance(graph_data, str):
            # 验证是否是有效的JSON
            try:
                json.loads(graph_data)
                graph_json = graph_data
            except json.JSONDecodeError:
                raise ValueError("提供的图形数据不是有效的JSON")
        else:
            raise ValueError("不支持的图形数据格式")

        # 生成内容ID（如果未提供）
        if not content_id:
            content_id = f"graph_{self._generate_id(graph_json)}"

        # 解析图形类型
        graph_type = None
        if metadata:
            if "graph_type" in metadata:
                graph_type = metadata["graph_type"]
            elif "content_type" in metadata:
                graph_type = metadata["content_type"]

        # 确定内容类型
        if graph_type == "flowchart":
            content_type = ContentType.FLOWCHART
        elif graph_type == "callgraph":
            content_type = ContentType.CALLGRAPH
        elif graph_type == "control_flow":
            content_type = ContentType.CONTROL_FLOW
        else:
            # 默认为流程图
            content_type = ContentType.FLOWCHART

        # 创建元数据
        meta_dict = metadata or {}

        # 解析图形数据以提取节点和边
        try:
            graph_data_dict = json.loads(graph_json)

            if "nodes" in graph_data_dict:
                meta_dict["node_count"] = len(graph_data_dict["nodes"])

            if "edges" in graph_data_dict:
                meta_dict["edge_count"] = len(graph_data_dict["edges"])

            # 存储节点和边
            if "nodes" not in meta_dict:
                meta_dict["nodes"] = graph_data_dict.get("nodes", [])

            if "edges" not in meta_dict:
                meta_dict["edges"] = graph_data_dict.get("edges", [])

        except Exception as e:
            logger.warning(f"解析图形数据时出错: {e}")

        graph_metadata = create_metadata(content_type=content_type, id=content_id, **meta_dict)

        # 存储内容
        self._save_content(content_id, graph_json.encode("utf-8"), content_type)

        # 存储元数据
        self._save_metadata(content_id, graph_metadata)

        # 创建嵌入向量
        embedding = self._generate_graph_embedding(graph_json)

        # 存储嵌入向量
        self._save_embedding(content_id, embedding)

        # 更新索引
        self._index[content_id] = {
            "type": content_type.value,
            "created_at": datetime.datetime.now().isoformat(),
            "node_count": meta_dict.get("node_count", 0),
            "edge_count": meta_dict.get("edge_count", 0),
            "graph_type": meta_dict.get("graph_type"),
        }
        self._save_index()

        return content_id

    def add_mixed_content(
        self,
        components: List[Dict[str, Any]],
        metadata: Optional[Dict[str, Any]] = None,
        content_id: Optional[str] = None,
    ) -> str:
        """
        添加混合内容（由多种内容类型组成）

        Args:
            components: 内容组件列表，每个组件是一个字典，包含id、type和可选的layout
            metadata: 元数据（可选）
            content_id: 内容ID（可选，如未提供将自动生成）

        Returns:
            内容ID
        """
        # 验证组件列表
        if not components:
            raise ValueError("组件列表不能为空")

        # 生成内容ID（如果未提供）
        if not content_id:
            component_ids = [comp["id"] for comp in components if "id" in comp]
            component_string = ",".join(component_ids)
            content_id = f"mixed_{self._generate_id(component_string)}"

        # 创建元数据
        meta_dict = metadata or {}

        # 添加混合内容特定元数据
        meta_dict["components"] = components

        # 确定主要内容类型
        primary_type = None
        if "primary_type" in meta_dict:
            try:
                primary_type = ContentType(meta_dict["primary_type"])
            except ValueError:
                logger.warning(f"无效的主要内容类型: {meta_dict['primary_type']}")

        mixed_metadata = create_metadata(content_type=ContentType.MIXED, id=content_id, **meta_dict)

        # 存储元数据
        self._save_metadata(content_id, mixed_metadata)

        # 创建混合嵌入向量
        embedding = self._generate_mixed_embedding(components)

        # 存储嵌入向量
        self._save_embedding(content_id, embedding)

        # 更新索引
        self._index[content_id] = {
            "type": ContentType.MIXED.value,
            "created_at": datetime.datetime.now().isoformat(),
            "component_count": len(components),
            "primary_type": primary_type.value if primary_type else None,
        }
        self._save_index()

        return content_id

    def get_content(self, content_id: str) -> Optional[Union[str, bytes]]:
        """
        获取内容

        Args:
            content_id: 内容ID

        Returns:
            内容数据或None
        """
        if content_id not in self._index:
            logger.warning(f"内容不存在: {content_id}")
            return None

        content_type = ContentType(self._index[content_id]["type"])
        content_path = self._get_content_path(content_id, content_type)

        if not os.path.exists(content_path):
            logger.warning(f"内容文件不存在: {content_path}")
            return None

        try:
            with open(content_path, "rb") as f:
                content = f.read()

            # 如果是文本内容，解码为字符串
            if content_type in [ContentType.TEXT, ContentType.CODE]:
                return content.decode("utf-8")

            # 其他类型保持为二进制
            return content

        except Exception as e:
            logger.error(f"读取内容失败: {e}")
            return None

    def get_metadata(self, content_id: str) -> Optional[MetadataSchema]:
        """
        获取元数据

        Args:
            content_id: 内容ID

        Returns:
            元数据对象或None
        """
        if content_id not in self._index:
            logger.warning(f"内容不存在: {content_id}")
            return None

        metadata_path = os.path.join(self.metadata_dir, f"{content_id}.json")

        if not os.path.exists(metadata_path):
            logger.warning(f"元数据文件不存在: {metadata_path}")
            return None

        try:
            with open(metadata_path, encoding="utf-8") as f:
                metadata_dict = json.load(f)

            # 根据内容类型创建适当的元数据对象
            content_type = ContentType(metadata_dict["content_type"])
            return self._create_metadata_object(metadata_dict, content_type)

        except Exception as e:
            logger.error(f"读取元数据失败: {e}")
            return None

    def get_embedding(self, content_id: str) -> Optional[np.ndarray]:
        """
        获取嵌入向量

        Args:
            content_id: 内容ID

        Returns:
            嵌入向量或None
        """
        if content_id not in self._index:
            logger.warning(f"内容不存在: {content_id}")
            return None

        embedding_path = os.path.join(self.embeddings_dir, f"{content_id}.npy")

        if not os.path.exists(embedding_path):
            logger.warning(f"嵌入向量文件不存在: {embedding_path}")
            return None

        try:
            embedding = np.load(embedding_path)
            return embedding

        except Exception as e:
            logger.error(f"读取嵌入向量失败: {e}")
            return None

    def search(
        self,
        query: str,
        content_types: Optional[List[ContentType]] = None,
        limit: int = 10,
        threshold: float = 0.5,
    ) -> List[Dict[str, Any]]:
        """
        搜索内容

        Args:
            query: 查询字符串
            content_types: 要搜索的内容类型（可选）
            limit: 最大结果数
            threshold: 相似度阈值

        Returns:
            搜索结果列表
        """
        # 为查询生成嵌入向量
        query_embedding = self._generate_text_embedding(query)

        # 筛选内容类型
        filtered_ids = self._index.keys()
        if content_types:
            content_type_values = [ct.value for ct in content_types]
            filtered_ids = [
                id for id in filtered_ids if self._index[id]["type"] in content_type_values
            ]

        # 计算相似度
        similarities = []
        for content_id in filtered_ids:
            embedding = self.get_embedding(content_id)
            if embedding is not None:
                similarity = self._cosine_similarity(query_embedding, embedding)
                if similarity >= threshold:
                    similarities.append((content_id, similarity))

        # 排序结果
        similarities.sort(key=lambda x: x[1], reverse=True)
        top_results = similarities[:limit]

        # 构建结果
        results = []
        for content_id, similarity in top_results:
            metadata = self.get_metadata(content_id)
            if metadata:
                result = {
                    "id": content_id,
                    "similarity": similarity,
                    "content_type": self._index[content_id]["type"],
                    "metadata": metadata.to_dict() if metadata else {},
                }
                results.append(result)

        return results

    def search_by_embedding(
        self,
        embedding: np.ndarray,
        content_types: Optional[List[ContentType]] = None,
        limit: int = 10,
        threshold: float = 0.5,
    ) -> List[Dict[str, Any]]:
        """
        使用嵌入向量搜索内容

        Args:
            embedding: 查询嵌入向量
            content_types: 要搜索的内容类型（可选）
            limit: 最大结果数
            threshold: 相似度阈值

        Returns:
            搜索结果列表
        """
        # 筛选内容类型
        filtered_ids = self._index.keys()
        if content_types:
            content_type_values = [ct.value for ct in content_types]
            filtered_ids = [
                id for id in filtered_ids if self._index[id]["type"] in content_type_values
            ]

        # 计算相似度
        similarities = []
        for content_id in filtered_ids:
            content_embedding = self.get_embedding(content_id)
            if content_embedding is not None:
                similarity = self._cosine_similarity(embedding, content_embedding)
                if similarity >= threshold:
                    similarities.append((content_id, similarity))

        # 排序结果
        similarities.sort(key=lambda x: x[1], reverse=True)
        top_results = similarities[:limit]

        # 构建结果
        results = []
        for content_id, similarity in top_results:
            metadata = self.get_metadata(content_id)
            if metadata:
                result = {
                    "id": content_id,
                    "similarity": similarity,
                    "content_type": self._index[content_id]["type"],
                    "metadata": metadata.to_dict() if metadata else {},
                }
                results.append(result)

        return results

    def search_similar_images(
        self,
        image_data: Union[str, bytes, BinaryIO],
        limit: int = 10,
        threshold: float = 0.5,
        method: str = "combined",
    ) -> List[Dict[str, Any]]:
        """
        搜索相似图像

        Args:
            image_data: 图像数据（文件路径、字节数据或文件对象）
            limit: 最大结果数
            threshold: 相似度阈值
            method: 相似度计算方法

        Returns:
            搜索结果列表
        """
        # 处理图像
        _, image_features = self.image_processor.process_image(image_data)

        # 筛选图像内容
        filtered_ids = [
            id for id in self._index.keys() if self._index[id]["type"] == ContentType.IMAGE.value
        ]

        # 计算相似度
        similarities = []
        for content_id in filtered_ids:
            # 获取图像特征
            content_metadata = self.get_metadata(content_id)
            if content_metadata:
                content_path = self._get_content_path(content_id, ContentType.IMAGE)
                if os.path.exists(content_path):
                    try:
                        with open(content_path, "rb") as f:
                            target_image_data = f.read()

                        # 处理目标图像
                        _, target_features = self.image_processor.process_image(target_image_data)

                        # 计算相似度
                        similarity = self.image_processor.compute_similarity(
                            image_features, target_features, method=method
                        )

                        if similarity >= threshold:
                            similarities.append((content_id, similarity))

                    except Exception as e:
                        logger.error(f"处理图像时出错: {e}")

        # 排序结果
        similarities.sort(key=lambda x: x[1], reverse=True)
        top_results = similarities[:limit]

        # 构建结果
        results = []
        for content_id, similarity in top_results:
            metadata = self.get_metadata(content_id)
            if metadata:
                result = {
                    "id": content_id,
                    "similarity": similarity,
                    "content_type": ContentType.IMAGE.value,
                    "metadata": metadata.to_dict() if metadata else {},
                }
                results.append(result)

        return results

    def search_similar_audio(
        self,
        audio_data: Union[str, bytes, BinaryIO, np.ndarray],
        sample_rate: Optional[int] = None,
        limit: int = 10,
        threshold: float = 0.5,
        method: str = "combined",
    ) -> List[Dict[str, Any]]:
        """
        搜索相似音频

        Args:
            audio_data: 音频数据（文件路径、字节数据、文件对象或NumPy数组）
            sample_rate: 采样率（当audio_data是NumPy数组时必须提供）
            limit: 最大结果数
            threshold: 相似度阈值
            method: 相似度计算方法

        Returns:
            搜索结果列表
        """
        # 处理音频
        _, audio_features = self.audio_processor.process_audio(audio_data, sample_rate=sample_rate)

        # 筛选音频内容
        filtered_ids = [
            id for id in self._index.keys() if self._index[id]["type"] == ContentType.AUDIO.value
        ]

        # 计算相似度
        similarities = []
        for content_id in filtered_ids:
            # 获取音频特征
            content_metadata = self.get_metadata(content_id)
            if content_metadata:
                content_path = self._get_content_path(content_id, ContentType.AUDIO)
                if os.path.exists(content_path):
                    try:
                        with open(content_path, "rb") as f:
                            target_audio_data = f.read()

                        # 处理目标音频
                        _, target_features = self.audio_processor.process_audio(target_audio_data)

                        # 计算相似度
                        similarity = self.audio_processor.compute_similarity(
                            audio_features, target_features, method=method
                        )

                        if similarity >= threshold:
                            similarities.append((content_id, similarity))

                    except Exception as e:
                        logger.error(f"处理音频时出错: {e}")

        # 排序结果
        similarities.sort(key=lambda x: x[1], reverse=True)
        top_results = similarities[:limit]

        # 构建结果
        results = []
        for content_id, similarity in top_results:
            metadata = self.get_metadata(content_id)
            if metadata:
                result = {
                    "id": content_id,
                    "similarity": similarity,
                    "content_type": ContentType.AUDIO.value,
                    "metadata": metadata.to_dict() if metadata else {},
                }
                results.append(result)

        return results

    def list_content(
        self,
        content_type: Optional[ContentType] = None,
        limit: int = 100,
        offset: int = 0,
        sort_by: str = "created_at",
        sort_order: str = "desc",
    ) -> List[Dict[str, Any]]:
        """
        列出内容

        Args:
            content_type: 内容类型过滤器（可选）
            limit: 最大结果数
            offset: 结果偏移量
            sort_by: 排序字段
            sort_order: 排序顺序

        Returns:
            内容列表
        """
        # 筛选内容类型
        filtered_ids = list(self._index.keys())
        if content_type:
            filtered_ids = [
                id for id in filtered_ids if self._index[id]["type"] == content_type.value
            ]

        # 排序
        def sort_key(content_id: Any) -> str:
            if sort_by == "created_at":
                return self._index[content_id].get("created_at", "")
            if sort_by == "id":
                return content_id
            if sort_by in self._index[content_id]:
                return self._index[content_id][sort_by]
            return ""

        filtered_ids.sort(key=sort_key, reverse=(sort_order.lower() == "desc"))

        # 分页
        paginated_ids = filtered_ids[offset : offset + limit]

        # 构建结果
        results = []
        for content_id in paginated_ids:
            metadata = self.get_metadata(content_id)
            if metadata:
                result = {
                    "id": content_id,
                    "content_type": self._index[content_id]["type"],
                    "created_at": self._index[content_id].get("created_at", ""),
                    "metadata": metadata.to_dict() if metadata else {},
                }
                results.append(result)

        return results

    def delete_content(self, content_id: str) -> bool:
        """
        删除内容

        Args:
            content_id: 内容ID

        Returns:
            是否成功删除
        """
        if content_id not in self._index:
            logger.warning(f"内容不存在: {content_id}")
            return False

        content_type = ContentType(self._index[content_id]["type"])

        # 删除内容文件
        content_path = self._get_content_path(content_id, content_type)
        if os.path.exists(content_path):
            os.remove(content_path)

        # 删除元数据文件
        metadata_path = os.path.join(self.metadata_dir, f"{content_id}.json")
        if os.path.exists(metadata_path):
            os.remove(metadata_path)

        # 删除嵌入向量文件
        embedding_path = os.path.join(self.embeddings_dir, f"{content_id}.npy")
        if os.path.exists(embedding_path):
            os.remove(embedding_path)

        # 从索引中删除
        del self._index[content_id]
        self._save_index()

        return True

    def update_metadata(self, content_id: str, metadata_updates: Dict[str, Any]) -> bool:
        """
        更新内容元数据

        Args:
            content_id: 内容ID
            metadata_updates: 元数据更新

        Returns:
            是否成功更新
        """
        if content_id not in self._index:
            logger.warning(f"内容不存在: {content_id}")
            return False

        # 获取现有元数据
        metadata = self.get_metadata(content_id)
        if not metadata:
            logger.warning(f"元数据不存在: {content_id}")
            return False

        # 更新元数据
        metadata_dict = metadata.to_dict()
        metadata_dict.update(metadata_updates)

        # 更新时间戳
        metadata_dict["updated_at"] = datetime.datetime.now().isoformat()

        # 创建新的元数据对象
        content_type = ContentType(metadata_dict["content_type"])
        updated_metadata = self._create_metadata_object(metadata_dict, content_type)

        # 保存更新后的元数据
        self._save_metadata(content_id, updated_metadata)

        # 更新索引中的相关字段
        for key, value in metadata_updates.items():
            if key in self._index[content_id]:
                self._index[content_id][key] = value

        self._save_index()

        return True

    def _create_directories(self) -> None:
        """创建必要的存储目录"""
        os.makedirs(self.storage_path, exist_ok=True)
        os.makedirs(self.content_dir, exist_ok=True)
        os.makedirs(self.metadata_dir, exist_ok=True)
        os.makedirs(self.embeddings_dir, exist_ok=True)
        os.makedirs(self.index_dir, exist_ok=True)
        os.makedirs(self.cache_dir, exist_ok=True)

        # 为每种内容类型创建子目录
        for content_type in ContentType:
            os.makedirs(os.path.join(self.content_dir, content_type.value), exist_ok=True)

    def _load_index(self) -> None:
        """加载内容索引"""
        index_path = os.path.join(self.index_dir, "content_index.json")

        if os.path.exists(index_path):
            try:
                with open(index_path, encoding="utf-8") as f:
                    self._index = json.load(f)

                logger.info(f"已加载 {len(self._index)} 个内容索引")
            except Exception as e:
                logger.error(f"加载索引失败: {e}")
                self._index = {}
        else:
            logger.info("索引文件不存在，创建新索引")
            self._index = {}

    def _save_index(self) -> None:
        """保存内容索引"""
        index_path = os.path.join(self.index_dir, "content_index.json")

        try:
            with open(index_path, "w", encoding="utf-8") as f:
                json.dump(self._index, f, ensure_ascii=False, indent=2)

            logger.debug(f"已保存 {len(self._index)} 个内容索引")
        except Exception as e:
            logger.error(f"保存索引失败: {e}")

    def _get_content_path(self, content_id: str, content_type: ContentType) -> str:
        """获取内容文件路径"""
        return os.path.join(self.content_dir, content_type.value, content_id)

    def _save_content(self, content_id: str, content: bytes, content_type: ContentType) -> None:
        """保存内容文件"""
        content_path = self._get_content_path(content_id, content_type)

        try:
            with open(content_path, "wb") as f:
                f.write(content)

            logger.debug(f"已保存内容: {content_id}")
        except Exception as e:
            logger.error(f"保存内容失败: {e}")
            raise

    def _save_metadata(self, content_id: str, metadata: MetadataSchema) -> None:
        """保存元数据"""
        metadata_path = os.path.join(self.metadata_dir, f"{content_id}.json")

        try:
            with open(metadata_path, "w", encoding="utf-8") as f:
                json.dump(metadata.to_dict(), f, ensure_ascii=False, indent=2)

            logger.debug(f"已保存元数据: {content_id}")
        except Exception as e:
            logger.error(f"保存元数据失败: {e}")
            raise

    def _save_embedding(self, content_id: str, embedding: np.ndarray) -> None:
        """保存嵌入向量"""
        embedding_path = os.path.join(self.embeddings_dir, f"{content_id}.npy")

        try:
            np.save(embedding_path, embedding)
            logger.debug(f"已保存嵌入向量: {content_id}")
        except Exception as e:
            logger.error(f"保存嵌入向量失败: {e}")
            raise

    def _generate_id(self, content: Union[str, bytes]) -> str:
        """
        为内容生成唯一ID

        Args:
            content: 内容（字符串或字节）

        Returns:
            唯一ID
        """
        # 创建哈希对象
        hasher = hashlib.md5(usedforsecurity=False)

        # 更新哈希
        if isinstance(content, str):
            hasher.update(content.encode("utf-8"))
        else:
            hasher.update(content)

        # 添加时间戳确保唯一性
        hasher.update(str(datetime.datetime.now().timestamp()).encode("utf-8"))

        # 返回哈希的前12位十六进制字符
        return hasher.hexdigest()[:12]

    def _generate_text_embedding(self, text: str) -> np.ndarray:
        """
        为文本生成嵌入向量

        Args:
            text: 文本内容

        Returns:
            嵌入向量
        """
        # 简单的词袋模型
        # 注意：这只是一个简单的示例，真实系统应使用更先进的嵌入方法
        words = text.lower().split()
        word_set = set(words)

        # 计算TF-IDF特征
        word_counts = {}
        for word in words:
            word_counts[word] = word_counts.get(word, 0) + 1

        # 生成特征向量
        vector = np.zeros(self.embedding_dim)

        for i, word in enumerate(word_counts.keys()):
            idx = int(hashlib.md5(word.encode()).hexdigest(), 16) % self.embedding_dim  # nosec B324
            vector[idx] += word_counts[word]

        # 归一化
        norm = np.linalg.norm(vector)
        if norm > 0:
            vector = vector / norm

        return vector

    def _generate_binary_embedding(self, binary_data: bytes) -> np.ndarray:
        """
        为二进制数据生成嵌入向量

        Args:
            binary_data: 二进制数据

        Returns:
            嵌入向量
        """
        # 对于二进制数据，我们使用简单的字节频率特征
        # 注意：这只是一个简单的示例，真实系统应使用更先进的嵌入方法

        # 如果数据过大，只使用前10MB
        max_size = 10 * 1024 * 1024
        if len(binary_data) > max_size:
            binary_data = binary_data[:max_size]

        # 计算字节频率
        byte_freq = np.zeros(256)
        for byte in binary_data:
            byte_freq[byte] += 1

        # 归一化
        if len(binary_data) > 0:
            byte_freq = byte_freq / len(binary_data)

        # 创建特征向量
        vector = np.zeros(self.embedding_dim)

        # 将字节频率特征映射到嵌入维度
        step = 256 / min(256, self.embedding_dim)
        for i in range(min(256, self.embedding_dim)):
            idx = int(i * step)
            vector[i] = byte_freq[idx]

        # 如果嵌入维度大于256，使用更复杂的特征
        if self.embedding_dim > 256:
            # 计算字节n-gram特征
            ngrams = {}
            for n in [2, 3, 4]:
                for i in range(len(binary_data) - n):
                    ngram = binary_data[i : i + n]
                    ngram_hash = int(hashlib.md5(ngram, usedforsecurity=False).hexdigest(), 16) % (
                        self.embedding_dim - 256
                    )
                    vector[256 + ngram_hash] += 1

            # 归一化n-gram特征
            norm = np.linalg.norm(vector[256:])
            if norm > 0:
                vector[256:] = vector[256:] / norm

        # 归一化整个向量
        norm = np.linalg.norm(vector)
        if norm > 0:
            vector = vector / norm

        return vector

    def _generate_code_embedding(self, code: str) -> np.ndarray:
        """
        为代码生成嵌入向量

        Args:
            code: 代码内容

        Returns:
            嵌入向量
        """
        # 对于代码，我们使用关键字和标识符特征
        # 注意：这只是一个简单的示例，真实系统应使用更先进的嵌入方法

        # 提取代码词元
        tokens = []
        current_token = ""

        for char in code:
            if char.isalnum() or char == "_":
                current_token += char
            else:
                if current_token:
                    tokens.append(current_token)
                    current_token = ""
                if not char.isspace():
                    tokens.append(char)

        if current_token:
            tokens.append(current_token)

        # 计算词元频率
        token_counts = {}
        for token in tokens:
            token_counts[token] = token_counts.get(token, 0) + 1

        # 生成特征向量
        vector = np.zeros(self.embedding_dim)

        for token, count in token_counts.items():
            idx = int(hashlib.md5(token.encode()).hexdigest(), 16) % self.embedding_dim  # nosec B324
            vector[idx] += count

        # 归一化
        norm = np.linalg.norm(vector)
        if norm > 0:
            vector = vector / norm

        return vector

    def _generate_graph_embedding(self, graph_json: str) -> np.ndarray:
        """
        为图形生成嵌入向量

        Args:
            graph_json: 图形数据（JSON字符串）

        Returns:
            嵌入向量
        """
        # 解析图形数据
        try:
            graph_data = json.loads(graph_json)
        except json.JSONDecodeError:
            logger.warning("无效的图形JSON数据")
            # 返回零向量
            return np.zeros(self.embedding_dim)

        # 提取节点和边
        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])

        # 创建特征向量
        vector = np.zeros(self.embedding_dim)

        # 节点特征
        node_idx = (
            int(hashlib.md5(b"node_count", usedforsecurity=False).hexdigest(), 16)
            % self.embedding_dim
        )
        vector[node_idx] = len(nodes)

        # 边特征
        edge_idx = (
            int(hashlib.md5(b"edge_count", usedforsecurity=False).hexdigest(), 16)
            % self.embedding_dim
        )
        vector[edge_idx] = len(edges)

        # 节点标签特征
        for node in nodes:
            node_label = node.get("label", "")
            if node_label:
                label_idx = (
                    int(hashlib.md5(node_label.encode()).hexdigest(), 16) % self.embedding_dim
                )  # nosec B324
                vector[label_idx] += 1

        # 边标签特征
        for edge in edges:
            edge_label = edge.get("label", "")
            if edge_label:
                label_idx = (
                    int(hashlib.md5(edge_label.encode()).hexdigest(), 16) % self.embedding_dim
                )  # nosec B324
                vector[label_idx] += 1

        # 归一化
        norm = np.linalg.norm(vector)
        if norm > 0:
            vector = vector / norm

        return vector

    def _generate_mixed_embedding(self, components: List[Dict[str, Any]]) -> np.ndarray:
        """
        为混合内容生成嵌入向量

        Args:
            components: 内容组件列表

        Returns:
            嵌入向量
        """
        # 获取所有组件的嵌入向量
        embeddings = []

        for component in components:
            component_id = component.get("id")
            if component_id and component_id in self._index:
                embedding = self.get_embedding(component_id)
                if embedding is not None:
                    # 应用权重（如果指定）
                    weight = component.get("weight", 1.0)
                    embeddings.append(embedding * weight)

        # 如果没有有效的嵌入向量，返回零向量
        if not embeddings:
            return np.zeros(self.embedding_dim)

        # 合并所有嵌入向量（加权平均）
        combined = np.mean(embeddings, axis=0)

        # 归一化
        norm = np.linalg.norm(combined)
        if norm > 0:
            combined = combined / norm

        return combined

    def _create_metadata_object(
        self, metadata_dict: Dict[str, Any], content_type: ContentType
    ) -> MetadataSchema:
        """
        根据内容类型创建适当的元数据对象

        Args:
            metadata_dict: 元数据字典
            content_type: 内容类型

        Returns:
            元数据对象
        """
        if content_type == ContentType.TEXT:
            return TextMetadata.from_dict(metadata_dict)
        if content_type == ContentType.IMAGE:
            return ImageMetadata.from_dict(metadata_dict)
        if content_type == ContentType.AUDIO:
            return AudioMetadata.from_dict(metadata_dict)
        if content_type == ContentType.BINARY:
            return BinaryMetadata.from_dict(metadata_dict)
        if content_type == ContentType.CODE:
            return CodeMetadata.from_dict(metadata_dict)
        if content_type in [ContentType.FLOWCHART, ContentType.CALLGRAPH, ContentType.CONTROL_FLOW]:
            return GraphMetadata.from_dict(metadata_dict)
        if content_type == ContentType.MIXED:
            return MixedContentMetadata.from_dict(metadata_dict)
        return MetadataSchema.from_dict(metadata_dict)

    def _cosine_similarity(self, v1: np.ndarray, v2: np.ndarray) -> float:
        """
        计算两个向量的余弦相似度

        Args:
            v1: 第一个向量
            v2: 第二个向量

        Returns:
            余弦相似度（0-1）
        """
        # 确保维度相同
        if v1.shape != v2.shape:
            # 调整为相同的维度
            dim = min(v1.shape[0], v2.shape[0])
            v1 = v1[:dim]
            v2 = v2[:dim]

        norm1 = np.linalg.norm(v1)
        norm2 = np.linalg.norm(v2)

        if norm1 == 0 or norm2 == 0:
            return 0.0

        return float(np.dot(v1, v2) / (norm1 * norm2))
