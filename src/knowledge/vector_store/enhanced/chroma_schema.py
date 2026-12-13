"""
增强的ChromaDB Schema设计
-----------------------

提供了优化的ChromaDB集合和数据模型设计，支持更高效的知识检索和管理。
"""

import enum
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, TypedDict, Union

from src.core.config import get_cors_origins


class CollectionType(enum.Enum):
    """ChromaDB集合类型"""

    BINARY_KNOWLEDGE = "binary_knowledge"  # 二进制分析知识
    VULNERABILITY_PATTERNS = "vulnerability_patterns"  # 漏洞模式
    CODE_SNIPPETS = "code_snippets"  # 代码片段
    DOCUMENTATION = "documentation"  # 文档
    ANALYSIS_RESULTS = "analysis_results"  # 分析结果
    USER_QUERIES = "user_queries"  # 用户查询历史


class DocumentType(enum.Enum):
    """文档类型"""

    KNOWLEDGE = "knowledge"  # 知识条目
    PATTERN = "pattern"  # 模式
    RESULT = "result"  # 结果
    QUERY = "query"  # 查询
    CODE = "code"  # 代码
    DOCUMENTATION = "documentation"  # 文档


class DocumentPriority(enum.Enum):
    """文档优先级"""

    LOW = "low"  # 低优先级
    MEDIUM = "medium"  # 中优先级
    HIGH = "high"  # 高优先级
    CRITICAL = "critical"  # 关键优先级


class DocumentSource(enum.Enum):
    """文档来源"""

    ANALYSIS = "analysis"  # 分析生成
    USER_INPUT = "user_input"  # 用户输入
    IMPORTED = "imported"  # 导入的数据
    LEARNED = "learned"  # 学习生成
    INFERENCE = "inference"  # 推理生成


class DocumentStatus(enum.Enum):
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

    # 时间相关
    created_at: str  # 创建时间 (ISO格式)
    updated_at: str  # 更新时间 (ISO格式)
    last_accessed: str  # 最后访问时间
    expiry_date: Optional[str]  # 过期时间 (可选)

    # 引用和关联
    parent_id: Optional[str]  # 父文档ID
    related_ids: List[str]  # 相关文档ID列表

    # 分类属性
    category: str  # 主分类
    subcategory: Optional[str]  # 子分类
    tags: List[str]  # 标签列表

    # 二进制相关
    binary_name: Optional[str]  # 二进制文件名
    binary_hash: Optional[str]  # 二进制哈希值
    binary_arch: Optional[str]  # 二进制架构

    # 漏洞相关
    vuln_type: Optional[str]  # 漏洞类型
    vuln_severity: Optional[str]  # 漏洞严重性
    cve_id: Optional[str]  # CVE ID

    # 用户和权限
    created_by: Optional[str]  # 创建者
    access_level: Optional[str]  # 访问级别

    # 使用统计
    usage_count: int  # 使用次数
    success_rate: Optional[float]  # 成功率

    # 自定义属性
    custom: Dict[str, Any]  # 自定义属性字典


@dataclass
class ChromaDocument:
    """ChromaDB文档模型"""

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

    @classmethod
    def create(
        cls,
        text: str,
        doc_type: Union[DocumentType, str],
        doc_source: Union[DocumentSource, str],
        collection_type: Union[CollectionType, str] = CollectionType.BINARY_KNOWLEDGE,
        metadata: Optional[Dict[str, Any]] = None,
        doc_id: Optional[str] = None,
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

        # 基本元数据
        base_metadata = {
            "doc_type": doc_type,
            "doc_source": doc_source,
            "status": DocumentStatus.ACTIVE.value,
            "priority": DocumentPriority.MEDIUM.value,
            "confidence": 1.0,
            "version": "1.0",
            "created_at": datetime.now().isoformat(),
            "tags": [],
            "usage_count": 0,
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


class ChromaCollectionManager:
    """ChromaDB集合管理器"""

    @staticmethod
    def default_schema() -> Dict[str, Dict[str, Any]]:
        """
        获取默认的集合架构定义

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
                },
                "embedding_function": "all-MiniLM-L6-v2",
                "metadata_schema": {
                    "doc_type": {"type": "string", "required": True},
                    "binary_name": {"type": "string"},
                    "binary_hash": {"type": "string"},
                    "binary_arch": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                },
            },
            CollectionType.VULNERABILITY_PATTERNS.value: {
                "description": "漏洞模式集合",
                "metadata": {
                    "collection_type": "patterns",
                    "domain": "vulnerability",
                    "version": "1.0",
                },
                "embedding_function": "all-mpnet-base-v2",
                "metadata_schema": {
                    "vuln_type": {"type": "string", "required": True},
                    "vuln_severity": {"type": "string"},
                    "cve_id": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                },
            },
            CollectionType.CODE_SNIPPETS.value: {
                "description": "代码片段集合",
                "metadata": {"collection_type": "code", "domain": "programming", "version": "1.0"},
                "embedding_function": "e5-small-v2",
                "metadata_schema": {
                    "language": {"type": "string", "required": True},
                    "library": {"type": "string"},
                    "source": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                },
            },
            CollectionType.DOCUMENTATION.value: {
                "description": "文档集合",
                "metadata": {
                    "collection_type": "documentation",
                    "domain": "reference",
                    "version": "1.0",
                },
                "embedding_function": "all-mpnet-base-v2",
                "metadata_schema": {
                    "doc_type": {"type": "string", "required": True},
                    "category": {"type": "string"},
                    "author": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                },
            },
            CollectionType.ANALYSIS_RESULTS.value: {
                "description": "分析结果集合",
                "metadata": {"collection_type": "results", "domain": "analysis", "version": "1.0"},
                "embedding_function": "all-MiniLM-L6-v2",
                "metadata_schema": {
                    "result_type": {"type": "string", "required": True},
                    "analysis_id": {"type": "string"},
                    "binary_hash": {"type": "string"},
                    "confidence": {"type": "float", "min": 0, "max": 1},
                    "tags": {"type": "list", "items_type": "string"},
                },
            },
            CollectionType.USER_QUERIES.value: {
                "description": "用户查询历史",
                "metadata": {
                    "collection_type": "queries",
                    "domain": "user_interaction",
                    "version": "1.0",
                },
                "embedding_function": "all-MiniLM-L6-v2",
                "metadata_schema": {
                    "user_id": {"type": "string"},
                    "query_type": {"type": "string"},
                    "session_id": {"type": "string"},
                    "successful": {"type": "boolean"},
                    "tags": {"type": "list", "items_type": "string"},
                },
            },
        }

    @staticmethod
    def validate_metadata(metadata: Dict[str, Any], schema: Dict[str, Dict[str, Any]]) -> bool:
        """
        验证元数据是否符合集合的元数据模式

        Args:
            metadata: 要验证的元数据
            schema: 元数据模式定义

        Returns:
            是否有效
        """
        # 检查必填字段
        for field, field_schema in schema.items():
            if field_schema.get("required", False) and field not in metadata:
                return False

        # 验证字段类型和值
        for field, value in metadata.items():
            if field in schema:
                field_schema = schema[field]

                # 检查类型
                if field_schema.get("type") == "string" and not isinstance(value, str):
                    return False
                if field_schema.get("type") == "float" and not isinstance(value, (float, int)):
                    return False
                if field_schema.get("type") == "int" and not isinstance(value, int):
                    return False
                if field_schema.get("type") == "boolean" and not isinstance(value, bool):
                    return False
                if field_schema.get("type") == "list":
                    if not isinstance(value, list):
                        return False

                    # 检查列表元素类型
                    items_type = field_schema.get("items_type")
                    if items_type and value:
                        if items_type == "string" and not all(
                            isinstance(item, str) for item in value
                        ):
                            return False
                        if items_type == "int" and not all(isinstance(item, int) for item in value):
                            return False
                        if items_type == "float" and not all(
                            isinstance(item, (float, int)) for item in value
                        ):
                            return False

                # 检查数值范围
                if field_schema.get("type") in ["float", "int"]:
                    if "min" in field_schema and value < field_schema["min"]:
                        return False
                    if "max" in field_schema and value > field_schema["max"]:
                        return False

        return True

    @staticmethod
    def optimized_index_settings() -> Dict[str, Dict[str, Any]]:
        """
        获取优化的索引设置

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
                "normalize_embeddings": True,  # 规范化嵌入向量
            },
            # 漏洞模式集合 - 较小集合，高优先级
            CollectionType.VULNERABILITY_PATTERNS.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 300,  # 高构建准确度
                "hnsw:search_ef": 150,  # 高搜索准确度
                "hnsw:M": 24,  # 更多连接以提高准确度
                "hnsw:num_threads": 4,
                "normalize_embeddings": True,
            },
            # 代码片段集合 - 较大集合，低优先级
            CollectionType.CODE_SNIPPETS.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 100,  # 较低的构建准确度，优化速度
                "hnsw:search_ef": 50,  # 较低的搜索准确度，优化速度
                "hnsw:M": 12,  # 较少连接数
                "hnsw:num_threads": 6,  # 更多线程处理大量数据
                "normalize_embeddings": True,
            },
            # 文档集合 - 大集合，低优先级
            CollectionType.DOCUMENTATION.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 80,  # 低构建准确度，优化速度
                "hnsw:search_ef": 40,  # 低搜索准确度，优化速度
                "hnsw:M": 8,  # 最少连接数
                "hnsw:num_threads": 8,  # 最多线程处理大量数据
                "normalize_embeddings": True,
            },
            # 分析结果集合 - 中等大小，中等优先级
            CollectionType.ANALYSIS_RESULTS.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 150,  # 中等构建准确度
                "hnsw:search_ef": 80,  # 中等搜索准确度
                "hnsw:M": 16,  # 默认连接数
                "hnsw:num_threads": 4,  # 默认线程数
                "normalize_embeddings": True,
            },
            # 用户查询集合 - 较小集合，高优先级
            CollectionType.USER_QUERIES.value: {
                "hnsw:space": "cosine",
                "hnsw:construction_ef": 250,  # 较高的构建准确度
                "hnsw:search_ef": 130,  # 较高的搜索准确度
                "hnsw:M": 20,  # 较多连接数
                "hnsw:num_threads": 2,  # 较少线程数，小集合
                "normalize_embeddings": True,
            },
        }


# 工具函数
def generate_chroma_schema_config() -> str:
    """
    生成ChromaDB配置文件内容（YAML格式）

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
        "persistence": {"enabled": True, "directory": "/chroma/chroma"},
        "anonymized_telemetry": {"enabled": False},
        "allow_reset": True,
        "api": {"log_requests": False, "log_responses": False},
        "index": {
            "set_config": {
                "n_segments": 2,
                "n_neighbors": 10,
                "pq_shards": 1,
            },
            "get_config": {"n_parallel": 8, "exact": False},
        },
        "logging": {
            "level": "INFO",
            "file": "/chroma/logs/chroma.log",
            "max_file_size": 10485760,  # 10MB
            "backup_count": 5,
            "console_enabled": True,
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

    return "\n".join(yaml_content)
