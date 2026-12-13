"""
优化的 ChromaDB Schema 设计
-------------------------

提供增强的 ChromaDB 集合和数据模型设计，支持更高效的知识检索和管理。
该模块实现了智能分片、类型感知搜索和自动数据版本控制。
"""

import enum
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, TypedDict, Union

from src.core.config import get_cors_origins


class CollectionType(enum.StrEnum):
    """ChromaDB 集合类型"""

    BINARY_KNOWLEDGE = "binary_knowledge"  # 二进制分析知识
    VULNERABILITY_PATTERNS = "vulnerability_patterns"  # 漏洞模式
    CODE_SNIPPETS = "code_snippets"  # 代码片段
    DOCUMENTATION = "documentation"  # 文档
    ANALYSIS_RESULTS = "analysis_results"  # 分析结果
    USER_QUERIES = "user_queries"  # 用户查询历史
    BINARY_SIGNATURES = "binary_signatures"  # 二进制签名
    LEARNING_RECORDS = "learning_records"  # 学习记录


class DocumentType(enum.StrEnum):
    """文档类型"""

    KNOWLEDGE = "knowledge"  # 知识条目
    PATTERN = "pattern"  # 模式
    RESULT = "result"  # 结果
    QUERY = "query"  # 查询
    CODE = "code"  # 代码
    DOCUMENTATION = "documentation"  # 文档
    SIGNATURE = "signature"  # 签名
    LEARNING = "learning"  # 学习记录


class DocumentPriority(enum.StrEnum):
    """文档优先级"""

    LOW = "low"  # 低优先级
    MEDIUM = "medium"  # 中优先级
    HIGH = "high"  # 高优先级
    CRITICAL = "critical"  # 关键优先级


class DocumentSource(enum.StrEnum):
    """文档来源"""

    ANALYSIS = "analysis"  # 分析生成
    USER_INPUT = "user_input"  # 用户输入
    IMPORTED = "imported"  # 导入的数据
    LEARNED = "learned"  # 学习生成
    INFERENCE = "inference"  # 推理生成
    AUTO_UPDATE = "auto_update"  # 自动更新


class DocumentStatus(enum.StrEnum):
    """文档状态"""

    DRAFT = "draft"  # 草稿
    ACTIVE = "active"  # 活跃
    DEPRECATED = "deprecated"  # 已弃用
    ARCHIVED = "archived"  # 已归档


class MetadataSchema(TypedDict, total=False):
    """元数据标准结构"""

    # 基本属性
    doc_type: str  # 文档类型
    doc_source: str  # 文档来源
    priority: str  # 优先级
    status: str  # 状态
    confidence: float  # 置信度分数 (0.0-1.0)
    version: str  # 版本号
    context_id: str  # 上下文ID(用于关联相关知识)

    # 时间相关
    created_at: str  # 创建时间 (ISO格式)
    updated_at: str  # 更新时间 (ISO格式)
    last_accessed: str  # 最后访问时间
    expiry_date: Optional[str]  # 过期时间 (可选)
    ttl: Optional[int]  # 生存时间(秒)

    # 引用和关联
    parent_id: Optional[str]  # 父文档ID
    related_ids: List[str]  # 相关文档ID列表
    replaced_by: Optional[str]  # 替换此文档的ID

    # 分类属性
    category: str  # 主分类
    subcategory: Optional[str]  # 子分类
    tags: List[str]  # 标签列表

    # 二进制相关
    binary_name: Optional[str]  # 二进制文件名
    binary_hash: Optional[str]  # 二进制哈希值
    binary_arch: Optional[str]  # 二进制架构
    binary_os: Optional[str]  # 操作系统
    binary_version: Optional[str]  # 二进制版本

    # 分片相关
    chunk_id: Optional[str]  # 分片ID
    chunk_index: Optional[int]  # 分片索引
    total_chunks: Optional[int]  # 总分片数
    original_text_hash: Optional[str]  # 原始文本哈希

    # 漏洞相关
    vuln_type: Optional[str]  # 漏洞类型
    vuln_severity: Optional[str]  # 漏洞严重性
    cve_id: Optional[str]  # CVE ID
    cvss_score: Optional[float]  # CVSS 分数

    # 用户和权限
    created_by: Optional[str]  # 创建者
    access_level: Optional[str]  # 访问级别

    # 使用统计
    usage_count: int  # 使用次数
    success_rate: Optional[float]  # 成功率
    hit_count: Optional[int]  # 命中次数
    last_hit_at: Optional[str]  # 最后命中时间

    # 增量更新相关
    content_hash: Optional[str]  # 内容哈希值
    previous_version_id: Optional[str]  # 前一版本ID
    version_notes: Optional[str]  # 版本说明
    is_latest: Optional[bool]  # 是否最新版本

    # 自定义属性
    custom: Dict[str, Any]  # 自定义属性字典


@dataclass
class ChromaDocument:
    """ChromaDB 文档模型"""

    id: str
    """文档ID"""

    text: str
    """文档文本内容"""

    metadata: MetadataSchema
    """文档元数据"""

    embedding: Optional[List[float]] = None
    """文档向量嵌入"""

    collection_name: Optional[str] = None
    """所属集合名称"""

    def __post_init__(self) -> None:
        """初始化后处理"""
        # 确保元数据中包含时间戳
        if "created_at" not in self.metadata:
            self.metadata["created_at"] = datetime.now().isoformat()

        # 自动生成内容哈希
        if "content_hash" not in self.metadata:
            self.metadata["content_hash"] = self._generate_content_hash()

        # 确保默认使用计数为0
        if "usage_count" not in self.metadata:
            self.metadata["usage_count"] = 0

        # 设置为最新版本
        if "is_latest" not in self.metadata:
            self.metadata["is_latest"] = True

    def _generate_content_hash(self) -> str:
        """生成内容哈希"""
        return hashlib.md5(self.text.encode("utf-8")).hexdigest()  # nosec B324

    @classmethod
    def create(
        cls,
        text: str,
        doc_type: Union[DocumentType, str],
        doc_source: Union[DocumentSource, str],
        collection_type: Union[CollectionType, str] = CollectionType.BINARY_KNOWLEDGE,
        metadata: Optional[Dict[str, Any]] = None,
        doc_id: Optional[str] = None,
        context_id: Optional[str] = None,
    ) -> "ChromaDocument":
        """
        创建新的文档

        Args:
            text: 文档内容
            doc_type: 文档类型
            doc_source: 文档来源
            collection_type: 集合类型
            metadata: 其他元数据
            doc_id: 自定义文档ID (可选)
            context_id: 上下文ID (可选，用于关联相关知识)

        Returns:
            新创建的文档
        """
        # 处理枚举类型
        if isinstance(doc_type, DocumentType):
            doc_type = doc_type.value
        if isinstance(doc_source, DocumentSource):
            doc_source = doc_source.value
        if isinstance(collection_type, CollectionType):
            collection_type = collection_type.value

        # 生成或使用上下文ID
        context_id = context_id or str(uuid.uuid4())

        # 基本元数据
        base_metadata = {
            "doc_type": doc_type,
            "doc_source": doc_source,
            "status": DocumentStatus.ACTIVE.value,
            "priority": DocumentPriority.MEDIUM.value,
            "confidence": 1.0,
            "version": "1.0",
            "created_at": datetime.now().isoformat(),
            "context_id": context_id,
            "tags": [],
            "usage_count": 0,
            "hit_count": 0,
            "is_latest": True,
            "custom": {},
        }

        # 合并用户提供的元数据
        if metadata:
            # 处理嵌套的custom字段
            if "custom" in metadata and "custom" in base_metadata:
                base_metadata["custom"].update(metadata.pop("custom", {}))

            # 合并其他字段
            base_metadata.update(metadata)

        # 生成或使用文档ID
        doc_id = doc_id or str(uuid.uuid4())

        return cls(id=doc_id, text=text, metadata=base_metadata, collection_name=collection_type)

    @classmethod
    def create_chunked(
        cls,
        text: str,
        chunk_size: int,
        doc_type: Union[DocumentType, str],
        doc_source: Union[DocumentSource, str],
        collection_type: Union[CollectionType, str] = CollectionType.BINARY_KNOWLEDGE,
        metadata: Optional[Dict[str, Any]] = None,
        context_id: Optional[str] = None,
    ) -> List["ChromaDocument"]:
        """
        将长文本分割成块并创建多个文档

        Args:
            text: 原始长文本
            chunk_size: 每个块的最大字符数
            doc_type: 文档类型
            doc_source: 文档来源
            collection_type: 集合类型
            metadata: 共享元数据
            context_id: 上下文ID (可选)

        Returns:
            文档块列表
        """
        # 确保有上下文ID
        context_id = context_id or str(uuid.uuid4())

        # 计算原始文本哈希
        original_text_hash = hashlib.md5(text.encode("utf-8")).hexdigest()  # nosec B324

        # 分割文本
        chunks = []
        for i in range(0, len(text), chunk_size):
            chunks.append(text[i : i + chunk_size])

        # 创建文档对象
        documents = []
        chunk_group_id = str(uuid.uuid4())  # 所有分块共享的组ID

        for i, chunk in enumerate(chunks):
            # 复制元数据
            chunk_metadata = metadata.copy() if metadata else {}

            # 添加分块信息
            chunk_metadata.update(
                {
                    "chunk_id": chunk_group_id,
                    "chunk_index": i,
                    "total_chunks": len(chunks),
                    "original_text_hash": original_text_hash,
                }
            )

            # 创建文档
            doc = cls.create(
                text=chunk,
                doc_type=doc_type,
                doc_source=doc_source,
                collection_type=collection_type,
                metadata=chunk_metadata,
                context_id=context_id,
            )

            documents.append(doc)

        return documents

    def create_new_version(
        self, text: str, metadata_updates: Optional[Dict[str, Any]] = None
    ) -> "ChromaDocument":
        """
        创建此文档的新版本

        Args:
            text: 新的文档内容
            metadata_updates: 元数据更新

        Returns:
            新版本的文档
        """
        # 创建新的元数据
        new_metadata = dict(self.metadata)

        # 更新基本版本信息
        current_version = self.metadata.get("version", "1.0")
        version_parts = current_version.split(".")

        # 增加小版本号
        if len(version_parts) > 1:
            version_parts[-1] = str(int(version_parts[-1]) + 1)
        else:
            version_parts.append("1")

        new_version = ".".join(version_parts)

        # 更新版本信息
        new_metadata.update(
            {
                "version": new_version,
                "updated_at": datetime.now().isoformat(),
                "previous_version_id": self.id,
                "is_latest": True,
            }
        )

        # 标记旧版本为非最新
        self.metadata["is_latest"] = False

        # 应用用户提供的元数据更新
        if metadata_updates:
            new_metadata.update(metadata_updates)

        # 创建新的文档ID
        new_id = str(uuid.uuid4())

        return ChromaDocument(
            id=new_id,
            text=text,
            metadata=new_metadata,
            embedding=None,  # 需要重新计算
            collection_name=self.collection_name,
        )

    def increment_usage(self) -> None:
        """增加使用计数"""
        self.metadata["usage_count"] = self.metadata.get("usage_count", 0) + 1
        self.metadata["hit_count"] = self.metadata.get("hit_count", 0) + 1
        self.metadata["last_hit_at"] = datetime.now().isoformat()

    def update_success_rate(self, success: bool) -> None:
        """
        更新成功率

        Args:
            success: 是否成功
        """
        hit_count = self.metadata.get("hit_count", 0)
        if hit_count == 0:
            self.metadata["success_rate"] = 1.0 if success else 0.0
            return

        success_rate = self.metadata.get("success_rate", 0.0)
        # 计算加权平均，新结果权重为10%
        new_rate = success_rate * 0.9 + (1.0 if success else 0.0) * 0.1
        self.metadata["success_rate"] = new_rate

    def to_dict(self) -> Dict[str, Any]:
        """转换为ChromaDB兼容的字典"""
        result = {"id": self.id, "document": self.text, "metadata": self.metadata}

        if self.embedding:
            result["embedding"] = self.embedding

        return result

    @classmethod
    def from_chroma_result(cls, result: Dict[str, Any]) -> List["ChromaDocument"]:
        """
        从ChromaDB查询结果创建文档列表

        Args:
            result: ChromaDB查询结果

        Returns:
            文档列表
        """
        documents = []

        # 确保有结果并且包含ids
        if not result or "ids" not in result or not result["ids"]:
            return documents

        # 遍历结果中的每个文档
        for i, doc_id in enumerate(result["ids"]):
            # 提取当前文档的数据
            text = (
                result["documents"][i]
                if "documents" in result and i < len(result["documents"])
                else ""
            )
            metadata = (
                result["metadatas"][i]
                if "metadatas" in result and i < len(result["metadatas"])
                else {}
            )
            embedding = (
                result["embeddings"][i]
                if "embeddings" in result and i < len(result["embeddings"])
                else None
            )

            # 创建文档对象
            doc = cls(id=doc_id, text=text, metadata=metadata, embedding=embedding)

            documents.append(doc)

        return documents

    def merge_chunks(chunks: List["ChromaDocument"]) -> "ChromaDocument":
        """
        合并多个分块文档

        Args:
            chunks: 分块文档列表

        Returns:
            合并后的文档
        """
        if not chunks:
            raise ValueError("没有提供分块进行合并")

        # 按照chunk_index排序
        sorted_chunks = sorted(chunks, key=lambda x: x.metadata.get("chunk_index", 0))

        # 合并文本
        merged_text = "".join(chunk.text for chunk in sorted_chunks)

        # 使用第一个分块的元数据作为基础
        base_metadata = dict(sorted_chunks[0].metadata)

        # 移除分块特定的元数据
        for key in ["chunk_id", "chunk_index", "total_chunks"]:
            if key in base_metadata:
                del base_metadata[key]

        # 创建新的文档
        return ChromaDocument(
            id=str(uuid.uuid4()),
            text=merged_text,
            metadata=base_metadata,
            collection_name=sorted_chunks[0].collection_name,
        )


class ChromaCollectionSettings:
    """ChromaDB 集合设置"""

    @staticmethod
    def get_schema() -> Dict[str, Dict[str, Any]]:
        """
        获取完整集合架构定义

        Returns:
            集合配置字典
        """
        return {
            CollectionType.BINARY_KNOWLEDGE.value: {
                "description": "二进制分析知识库",
                "metadata": {
                    "collection_type": "knowledge",
                    "domain": "binary_analysis",
                    "version": "1.0",
                    "requires_validation": True,
                },
                "embedding_function": "all-MiniLM-L6-v2",
                "metadata_schema": {
                    "doc_type": {"type": "string", "required": True},
                    "binary_name": {"type": "string"},
                    "binary_hash": {"type": "string"},
                    "binary_arch": {"type": "string"},
                    "binary_os": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                    "is_latest": {"type": "boolean"},
                },
            },
            CollectionType.VULNERABILITY_PATTERNS.value: {
                "description": "漏洞模式集合",
                "metadata": {
                    "collection_type": "patterns",
                    "domain": "vulnerability",
                    "version": "1.0",
                    "requires_validation": True,
                },
                "embedding_function": "all-mpnet-base-v2",
                "metadata_schema": {
                    "vuln_type": {"type": "string", "required": True},
                    "vuln_severity": {"type": "string"},
                    "cve_id": {"type": "string"},
                    "cvss_score": {"type": "float", "min": 0, "max": 10},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                    "is_latest": {"type": "boolean"},
                },
            },
            CollectionType.CODE_SNIPPETS.value: {
                "description": "代码片段集合",
                "metadata": {
                    "collection_type": "code",
                    "domain": "programming",
                    "version": "1.0",
                    "requires_validation": False,
                },
                "embedding_function": "e5-small-v2",
                "metadata_schema": {
                    "language": {"type": "string", "required": True},
                    "library": {"type": "string"},
                    "source": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                    "is_latest": {"type": "boolean"},
                },
            },
            CollectionType.DOCUMENTATION.value: {
                "description": "文档集合",
                "metadata": {
                    "collection_type": "documentation",
                    "domain": "reference",
                    "version": "1.0",
                    "requires_validation": False,
                },
                "embedding_function": "all-mpnet-base-v2",
                "metadata_schema": {
                    "doc_type": {"type": "string", "required": True},
                    "category": {"type": "string"},
                    "author": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                    "chunk_id": {"type": "string"},
                    "chunk_index": {"type": "integer"},
                    "total_chunks": {"type": "integer"},
                    "original_text_hash": {"type": "string"},
                    "is_latest": {"type": "boolean"},
                },
            },
            CollectionType.ANALYSIS_RESULTS.value: {
                "description": "分析结果集合",
                "metadata": {
                    "collection_type": "results",
                    "domain": "analysis",
                    "version": "1.0",
                    "requires_validation": True,
                },
                "embedding_function": "all-MiniLM-L6-v2",
                "metadata_schema": {
                    "result_type": {"type": "string", "required": True},
                    "analysis_id": {"type": "string"},
                    "binary_hash": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                    "is_latest": {"type": "boolean"},
                },
            },
            CollectionType.USER_QUERIES.value: {
                "description": "用户查询历史",
                "metadata": {
                    "collection_type": "queries",
                    "domain": "user_interaction",
                    "version": "1.0",
                    "ttl_enabled": True,
                    "default_ttl": 2592000,  # 30天，单位秒
                },
                "embedding_function": "all-MiniLM-L6-v2",
                "metadata_schema": {
                    "user_id": {"type": "string"},
                    "query_type": {"type": "string"},
                    "session_id": {"type": "string"},
                    "successful": {"type": "boolean"},
                    "tags": {"type": "list", "items_type": "string"},
                    "ttl": {"type": "integer"},
                },
            },
            CollectionType.BINARY_SIGNATURES.value: {
                "description": "二进制签名集合",
                "metadata": {
                    "collection_type": "signatures",
                    "domain": "binary_analysis",
                    "version": "1.0",
                    "requires_validation": True,
                },
                "embedding_function": "all-MiniLM-L6-v2",
                "metadata_schema": {
                    "signature_type": {"type": "string", "required": True},
                    "binary_type": {"type": "string"},
                    "match_confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                    "is_latest": {"type": "boolean"},
                },
            },
            CollectionType.LEARNING_RECORDS.value: {
                "description": "学习记录集合",
                "metadata": {
                    "collection_type": "learning",
                    "domain": "machine_learning",
                    "version": "1.0",
                    "requires_validation": False,
                },
                "embedding_function": "all-mpnet-base-v2",
                "metadata_schema": {
                    "learning_type": {"type": "string", "required": True},
                    "source_id": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                    "is_latest": {"type": "boolean"},
                },
            },
        }

    @staticmethod
    def get_optimized_index_settings() -> Dict[str, Dict[str, Any]]:
        """
        获取每种集合类型的优化索引设置

        Returns:
            索引设置字典
        """
        return {
            # 二进制知识集合 - 中等大小，高优先级
            CollectionType.BINARY_KNOWLEDGE.value: {
                "hnsw:space": "cosine",  # 余弦相似度空间
                "hnsw:construction_ef": 200,  # 较高的构建准确度
                "hnsw:search_ef": 100,  # 较高的搜索准确度
                "hnsw:M": 16,  # 默认连接数
                "hnsw:num_threads": 4,  # 索引构建线程数
            },
            # 漏洞模式集合 - 较小集合，高优先级
            CollectionType.VULNERABILITY_PATTERNS.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 300,  # 高构建准确度
                "hnsw:search_ef": 150,  # 高搜索准确度
                "hnsw:M": 24,  # 更多连接以提高准确度
                "hnsw:num_threads": 4,
            },
            # 代码片段集合 - 较大集合，低优先级
            CollectionType.CODE_SNIPPETS.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 100,  # 较低的构建准确度，优化速度
                "hnsw:search_ef": 50,  # 较低的搜索准确度，优化速度
                "hnsw:M": 12,  # 较少连接数
                "hnsw:num_threads": 6,  # 更多线程处理大量数据
            },
            # 文档集合 - 大集合，低优先级
            CollectionType.DOCUMENTATION.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 80,  # 低构建准确度，优化速度
                "hnsw:search_ef": 40,  # 低搜索准确度，优化速度
                "hnsw:M": 8,  # 最少连接数
                "hnsw:num_threads": 8,  # 最多线程处理大量数据
            },
            # 分析结果集合 - 中等大小，中等优先级
            CollectionType.ANALYSIS_RESULTS.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 150,  # 中等构建准确度
                "hnsw:search_ef": 80,  # 中等搜索准确度
                "hnsw:M": 16,  # 默认连接数
                "hnsw:num_threads": 4,  # 默认线程数
            },
            # 用户查询集合 - 较小集合，高优先级
            CollectionType.USER_QUERIES.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 250,  # 较高的构建准确度
                "hnsw:search_ef": 130,  # 较高的搜索准确度
                "hnsw:M": 20,  # 较多连接数
                "hnsw:num_threads": 2,  # 较少线程数，小集合
            },
            # 二进制签名集合 - 中等大小，高优先级
            CollectionType.BINARY_SIGNATURES.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 250,  # 较高的构建准确度
                "hnsw:search_ef": 120,  # 较高的搜索准确度
                "hnsw:M": 20,  # 较多连接数
                "hnsw:num_threads": 4,  # 中等线程数
            },
            # 学习记录集合 - 大集合，低优先级
            CollectionType.LEARNING_RECORDS.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 120,  # 中低构建准确度
                "hnsw:search_ef": 60,  # 中低搜索准确度
                "hnsw:M": 12,  # 较少连接数
                "hnsw:num_threads": 6,  # 较多线程处理大量数据
            },
        }

    @staticmethod
    def validate_metadata(
        metadata: Dict[str, Any], collection_type: Union[CollectionType, str]
    ) -> Tuple[bool, Optional[str]]:
        """
        验证元数据是否符合集合的元数据模式

        Args:
            metadata: 要验证的元数据
            collection_type: 集合类型

        Returns:
            (是否有效, 错误消息)
        """
        # 获取集合类型
        if isinstance(collection_type, CollectionType):
            collection_type = collection_type.value

        # 获取模式
        schema_map = ChromaCollectionSettings.get_schema()
        if collection_type not in schema_map:
            return False, f"未知的集合类型: {collection_type}"

        collection_schema = schema_map[collection_type]
        metadata_schema = collection_schema.get("metadata_schema", {})

        # 检查必填字段
        for field, field_schema in metadata_schema.items():
            if field_schema.get("required", False) and field not in metadata:
                return False, f"缺少必填字段: {field}"

        # 验证字段类型和值
        for field, value in metadata.items():
            if field in metadata_schema:
                field_schema = metadata_schema[field]

                # 检查类型
                if field_schema.get("type") == "string" and not isinstance(value, str):
                    return False, f"字段 {field} 应该是字符串"
                if field_schema.get("type") == "float" and not isinstance(value, (float, int)):
                    return False, f"字段 {field} 应该是浮点数"
                if field_schema.get("type") == "integer" and not isinstance(value, int):
                    return False, f"字段 {field} 应该是整数"
                if field_schema.get("type") == "boolean" and not isinstance(value, bool):
                    return False, f"字段 {field} 应该是布尔值"
                if field_schema.get("type") == "list":
                    if not isinstance(value, list):
                        return False, f"字段 {field} 应该是列表"

                    # 检查列表元素类型
                    items_type = field_schema.get("items_type")
                    if items_type and value:
                        if items_type == "string" and not all(
                            isinstance(item, str) for item in value
                        ):
                            return False, f"字段 {field} 的列表元素应该都是字符串"
                        if items_type == "integer" and not all(
                            isinstance(item, int) for item in value
                        ):
                            return False, f"字段 {field} 的列表元素应该都是整数"
                        if items_type == "float" and not all(
                            isinstance(item, (float, int)) for item in value
                        ):
                            return False, f"字段 {field} 的列表元素应该都是浮点数"

                # 检查数值范围
                if field_schema.get("type") in ["float", "integer"]:
                    if "min" in field_schema and value < field_schema["min"]:
                        return False, f"字段 {field} 值应该大于等于 {field_schema['min']}"
                    if "max" in field_schema and value > field_schema["max"]:
                        return False, f"字段 {field} 值应该小于等于 {field_schema['max']}"

        return True, None


# 工具函数
def generate_chroma_config(output_path: Optional[str] = None) -> str:
    """
    生成ChromaDB优化配置文件内容并可选择性地保存

    Args:
        output_path: 可选的输出文件路径

    Returns:
        YAML配置内容
    """
    # 基础服务器配置
    config = {
        "server": {
            "host": "0.0.0.0",
            "port": 8000,
            "cors_allow_origins": get_cors_origins(),
            "auth": {"enabled": False, "credentials_file": "/chroma/credentials.yaml"},
            "ssl": {"enabled": False},
        },
        "telemetry": {"enabled": False},
        "persistence": {
            "enabled": True,
            "directory": "/chroma/chroma",
            "backup": {
                "enabled": True,
                "directory": "/chroma/backups",
                "interval_hours": 24,
                "max_backups": 7,
            },
        },
        "anonymized_telemetry": {"enabled": False},
        "allow_reset": False,
        "api": {"log_requests": False, "log_responses": False},
        "index": {
            "set_config": {
                "n_segments": 4,  # 增加段数以提高并行性
                "n_neighbors": 12,  # 增加邻居数以提高准确性
                "pq_shards": 2,  # 增加PQ分片
                "replication_factor": 1,  # 存储副本
            },
            "get_config": {"n_parallel": 8, "exact": False},
        },
        "logging": {
            "level": "INFO",
            "file": "/chroma/logs/chroma.log",
            "max_file_size": 20971520,  # 20MB
            "backup_count": 10,
            "console_enabled": True,
        },
        "limits": {
            "max_batch_size": 1000,  # 最大批处理大小
            "max_concurrent_requests": 100,  # 最大并发请求数
        },
        "performance": {
            "collection_cache_size": 1000,  # 集合缓存大小
            "preload_collections": [  # 预加载集合
                CollectionType.BINARY_KNOWLEDGE.value,
                CollectionType.VULNERABILITY_PATTERNS.value,
            ],
        },
    }

    # 转换为YAML
    yaml_content = []
    yaml_content.append("# 优化的ChromaDB配置文件")
    yaml_content.append("# 自动生成于 " + datetime.now().isoformat())
    yaml_content.append("")

    # 递归转换字典为YAML字符串
    def dict_to_yaml(d: Any, indent: int = 0) -> Any:
        lines = []
        for key, value in d.items():
            if isinstance(value, dict):
                lines.append(" " * indent + key + ":")
                lines.extend(dict_to_yaml(value, indent + 2))
            elif isinstance(value, list):
                if not value:
                    lines.append(" " * indent + key + ": []")
                elif isinstance(value[0], dict):
                    lines.append(" " * indent + key + ":")
                    for item in value:
                        lines.append(" " * indent + "  -")
                        lines.extend(dict_to_yaml(item, indent + 4))
                else:
                    lines.append(" " * indent + key + ":")
                    for item in value:
                        lines.append(" " * indent + "  - " + str(item))
            else:
                lines.append(" " * indent + key + ": " + str(value))
        return lines

    yaml_content.extend(dict_to_yaml(config))
    yaml_str = "\n".join(yaml_content)

    # 可选保存到文件
    if output_path:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(yaml_str)

    return yaml_str


class ChromaSchemaMigration:
    """ChromaDB 集合架构迁移工具"""

    @staticmethod
    def get_migration_plan(
        source_schema: Dict[str, Any], target_schema: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        获取从源架构到目标架构的迁移计划

        Args:
            source_schema: 源架构
            target_schema: 目标架构

        Returns:
            迁移计划字典
        """
        plan = {
            "new_collections": [],
            "delete_collections": [],
            "modify_collections": [],
            "add_fields": {},
            "remove_fields": {},
            "rename_fields": [],
        }

        # 查找新增和删除的集合
        source_collections = set(source_schema.keys())
        target_collections = set(target_schema.keys())

        plan["new_collections"] = list(target_collections - source_collections)
        plan["delete_collections"] = list(source_collections - target_collections)

        # 检查需要修改的集合
        for coll_name in source_collections.intersection(target_collections):
            source_coll = source_schema[coll_name]
            target_coll = target_schema[coll_name]

            # 检查元数据模式变更
            if source_coll.get("metadata_schema", {}) != target_coll.get("metadata_schema", {}):
                plan["modify_collections"].append(coll_name)

                # 字段变更
                source_fields = set(source_coll.get("metadata_schema", {}).keys())
                target_fields = set(target_coll.get("metadata_schema", {}).keys())

                added_fields = target_fields - source_fields
                removed_fields = source_fields - target_fields

                if added_fields:
                    plan["add_fields"][coll_name] = list(added_fields)

                if removed_fields:
                    plan["remove_fields"][coll_name] = list(removed_fields)

        return plan

    @staticmethod
    def apply_migration(
        plan: Dict[str, Any],
        client: Any,  # ChromaDB客户端
        verbose: bool = False,
    ) -> Dict[str, Any]:
        """
        应用迁移计划

        Args:
            plan: 迁移计划
            client: ChromaDB客户端
            verbose: 是否打印详细日志

        Returns:
            执行结果字典
        """
        results = {
            "success": True,
            "created_collections": [],
            "deleted_collections": [],
            "modified_collections": [],
            "errors": [],
        }

        try:
            # 创建新集合
            for coll_name in plan["new_collections"]:
                try:
                    schema = ChromaCollectionSettings.get_schema().get(coll_name, {})

                    if verbose:
                        print(f"创建集合: {coll_name}")

                    client.create_collection(name=coll_name, metadata=schema.get("metadata", {}))

                    results["created_collections"].append(coll_name)
                except Exception as e:
                    error_msg = f"创建集合 {coll_name} 失败: {e!s}"
                    results["errors"].append(error_msg)
                    results["success"] = False

                    if verbose:
                        print(f"错误: {error_msg}")

            # 删除集合
            for coll_name in plan["delete_collections"]:
                try:
                    if verbose:
                        print(f"删除集合: {coll_name}")

                    client.delete_collection(name=coll_name)
                    results["deleted_collections"].append(coll_name)
                except Exception as e:
                    error_msg = f"删除集合 {coll_name} 失败: {e!s}"
                    results["errors"].append(error_msg)
                    results["success"] = False

                    if verbose:
                        print(f"错误: {error_msg}")

            # 修改集合
            for coll_name in plan["modify_collections"]:
                try:
                    # 获取集合
                    collection = client.get_collection(name=coll_name)

                    # 应用新的元数据模式
                    schema = ChromaCollectionSettings.get_schema().get(coll_name, {})

                    if verbose:
                        print(f"修改集合: {coll_name}")

                    # 更新集合元数据
                    collection.modify(metadata=schema.get("metadata", {}))

                    results["modified_collections"].append(coll_name)
                except Exception as e:
                    error_msg = f"修改集合 {coll_name} 失败: {e!s}"
                    results["errors"].append(error_msg)
                    results["success"] = False

                    if verbose:
                        print(f"错误: {error_msg}")

            return results

        except Exception as e:
            results["success"] = False
            results["errors"].append(f"迁移过程中发生错误: {e!s}")
            return results
