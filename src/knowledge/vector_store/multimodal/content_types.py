"""
多模态内容类型定义
定义多模态知识存储中各种内容类型和元数据模式
"""

import datetime
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Union


class ContentType(Enum):
    """多模态内容类型枚举"""

    TEXT = "text"  # 文本内容
    IMAGE = "image"  # 图像内容
    AUDIO = "audio"  # 音频内容
    BINARY = "binary"  # 二进制数据
    CODE = "code"  # 代码
    FLOWCHART = "flowchart"  # 流程图
    CALLGRAPH = "callgraph"  # 调用图
    CONTROL_FLOW = "control_flow"  # 控制流图
    MIXED = "mixed"  # 混合内容


@dataclass
class MetadataSchema:
    """元数据模式基类"""

    id: str  # 唯一标识符
    content_type: ContentType  # 内容类型
    title: Optional[str] = None  # 标题
    description: Optional[str] = None  # 描述
    tags: List[str] = field(default_factory=list)  # 标签列表
    source: Optional[str] = None  # 来源
    created_at: datetime.datetime = field(default_factory=datetime.datetime.now)  # 创建时间
    updated_at: Optional[datetime.datetime] = None  # 更新时间
    version: str = "1.0"  # 版本号
    language: Optional[str] = None  # 语言（适用于文本和代码）
    related_ids: List[str] = field(default_factory=list)  # 相关内容ID
    custom_metadata: Dict[str, Any] = field(default_factory=dict)  # 自定义元数据

    def to_dict(self) -> Dict[str, Any]:
        """
        将元数据转换为字典

        Returns:
            元数据字典
        """
        result = {
            "id": self.id,
            "content_type": self.content_type.value,
            "created_at": self.created_at.isoformat(),
            "version": self.version,
        }

        # 添加可选字段
        if self.title:
            result["title"] = self.title
        if self.description:
            result["description"] = self.description
        if self.tags:
            result["tags"] = self.tags
        if self.source:
            result["source"] = self.source
        if self.updated_at:
            result["updated_at"] = self.updated_at.isoformat()
        if self.language:
            result["language"] = self.language
        if self.related_ids:
            result["related_ids"] = self.related_ids
        if self.custom_metadata:
            result["custom_metadata"] = self.custom_metadata

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MetadataSchema":
        """
        从字典创建元数据

        Args:
            data: 元数据字典

        Returns:
            元数据对象
        """
        # 处理必需字段
        id = data["id"]
        content_type = ContentType(data["content_type"])

        # 处理日期时间字段
        created_at = (
            datetime.datetime.fromisoformat(data["created_at"])
            if "created_at" in data
            else datetime.datetime.now()
        )

        updated_at = (
            datetime.datetime.fromisoformat(data["updated_at"]) if "updated_at" in data else None
        )

        # 创建基础元数据实例
        metadata = cls(
            id=id,
            content_type=content_type,
            title=data.get("title"),
            description=data.get("description"),
            tags=data.get("tags", []),
            source=data.get("source"),
            created_at=created_at,
            updated_at=updated_at,
            version=data.get("version", "1.0"),
            language=data.get("language"),
            related_ids=data.get("related_ids", []),
            custom_metadata=data.get("custom_metadata", {}),
        )

        return metadata


@dataclass
class TextMetadata(MetadataSchema):
    """文本内容元数据"""

    word_count: Optional[int] = None  # 字数
    summary: Optional[str] = None  # 摘要
    reading_time: Optional[int] = None  # 阅读时间（秒）

    def to_dict(self) -> Dict[str, Any]:
        """
        将元数据转换为字典

        Returns:
            元数据字典
        """
        result = super().to_dict()

        if self.word_count is not None:
            result["word_count"] = self.word_count
        if self.summary:
            result["summary"] = self.summary
        if self.reading_time is not None:
            result["reading_time"] = self.reading_time

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TextMetadata":
        """
        从字典创建元数据

        Args:
            data: 元数据字典

        Returns:
            元数据对象
        """
        # 创建基础元数据
        base_metadata = super().from_dict(data)

        # 添加文本特定字段
        text_metadata = cls(
            id=base_metadata.id,
            content_type=base_metadata.content_type,
            title=base_metadata.title,
            description=base_metadata.description,
            tags=base_metadata.tags,
            source=base_metadata.source,
            created_at=base_metadata.created_at,
            updated_at=base_metadata.updated_at,
            version=base_metadata.version,
            language=base_metadata.language,
            related_ids=base_metadata.related_ids,
            custom_metadata=base_metadata.custom_metadata,
            word_count=data.get("word_count"),
            summary=data.get("summary"),
            reading_time=data.get("reading_time"),
        )

        return text_metadata


@dataclass
class ImageMetadata(MetadataSchema):
    """图像内容元数据"""

    width: Optional[int] = None  # 宽度（像素）
    height: Optional[int] = None  # 高度（像素）
    format: Optional[str] = None  # 格式（如PNG、JPEG等）
    dpi: Optional[int] = None  # 每英寸点数
    color_mode: Optional[str] = None  # 颜色模式（如RGB、CMYK等）
    caption: Optional[str] = None  # 图像说明
    objects: List[Dict[str, Any]] = field(default_factory=list)  # 检测到的对象

    def to_dict(self) -> Dict[str, Any]:
        """将元数据转换为字典"""
        result = super().to_dict()

        if self.width is not None:
            result["width"] = self.width
        if self.height is not None:
            result["height"] = self.height
        if self.format:
            result["format"] = self.format
        if self.dpi is not None:
            result["dpi"] = self.dpi
        if self.color_mode:
            result["color_mode"] = self.color_mode
        if self.caption:
            result["caption"] = self.caption
        if self.objects:
            result["objects"] = self.objects

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ImageMetadata":
        """从字典创建元数据"""
        base_metadata = super().from_dict(data)

        image_metadata = cls(
            id=base_metadata.id,
            content_type=base_metadata.content_type,
            title=base_metadata.title,
            description=base_metadata.description,
            tags=base_metadata.tags,
            source=base_metadata.source,
            created_at=base_metadata.created_at,
            updated_at=base_metadata.updated_at,
            version=base_metadata.version,
            language=base_metadata.language,
            related_ids=base_metadata.related_ids,
            custom_metadata=base_metadata.custom_metadata,
            width=data.get("width"),
            height=data.get("height"),
            format=data.get("format"),
            dpi=data.get("dpi"),
            color_mode=data.get("color_mode"),
            caption=data.get("caption"),
            objects=data.get("objects", []),
        )

        return image_metadata


@dataclass
class AudioMetadata(MetadataSchema):
    """音频内容元数据"""

    duration: Optional[float] = None  # 持续时间（秒）
    sample_rate: Optional[int] = None  # 采样率（Hz）
    channels: Optional[int] = None  # 声道数
    format: Optional[str] = None  # 格式（如MP3、WAV等）
    bit_rate: Optional[int] = None  # 比特率（kbps）
    transcript: Optional[str] = None  # 转录文本
    speakers: List[str] = field(default_factory=list)  # 说话者标识符

    def to_dict(self) -> Dict[str, Any]:
        """将元数据转换为字典"""
        result = super().to_dict()

        if self.duration is not None:
            result["duration"] = self.duration
        if self.sample_rate is not None:
            result["sample_rate"] = self.sample_rate
        if self.channels is not None:
            result["channels"] = self.channels
        if self.format:
            result["format"] = self.format
        if self.bit_rate is not None:
            result["bit_rate"] = self.bit_rate
        if self.transcript:
            result["transcript"] = self.transcript
        if self.speakers:
            result["speakers"] = self.speakers

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AudioMetadata":
        """从字典创建元数据"""
        base_metadata = super().from_dict(data)

        audio_metadata = cls(
            id=base_metadata.id,
            content_type=base_metadata.content_type,
            title=base_metadata.title,
            description=base_metadata.description,
            tags=base_metadata.tags,
            source=base_metadata.source,
            created_at=base_metadata.created_at,
            updated_at=base_metadata.updated_at,
            version=base_metadata.version,
            language=base_metadata.language,
            related_ids=base_metadata.related_ids,
            custom_metadata=base_metadata.custom_metadata,
            duration=data.get("duration"),
            sample_rate=data.get("sample_rate"),
            channels=data.get("channels"),
            format=data.get("format"),
            bit_rate=data.get("bit_rate"),
            transcript=data.get("transcript"),
            speakers=data.get("speakers", []),
        )

        return audio_metadata


@dataclass
class BinaryMetadata(MetadataSchema):
    """二进制内容元数据"""

    size: Optional[int] = None  # 文件大小（字节）
    hash_md5: Optional[str] = None  # MD5哈希值
    hash_sha256: Optional[str] = None  # SHA256哈希值
    file_type: Optional[str] = None  # 文件类型
    magic_signature: Optional[str] = None  # 魔术字节签名
    mime_type: Optional[str] = None  # MIME类型
    architecture: Optional[str] = None  # 架构（如x86、ARM等）
    entropy: Optional[float] = None  # 文件熵
    is_executable: bool = False  # 是否可执行

    def to_dict(self) -> Dict[str, Any]:
        """将元数据转换为字典"""
        result = super().to_dict()

        if self.size is not None:
            result["size"] = self.size
        if self.hash_md5:
            result["hash_md5"] = self.hash_md5
        if self.hash_sha256:
            result["hash_sha256"] = self.hash_sha256
        if self.file_type:
            result["file_type"] = self.file_type
        if self.magic_signature:
            result["magic_signature"] = self.magic_signature
        if self.mime_type:
            result["mime_type"] = self.mime_type
        if self.architecture:
            result["architecture"] = self.architecture
        if self.entropy is not None:
            result["entropy"] = self.entropy

        result["is_executable"] = self.is_executable

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BinaryMetadata":
        """从字典创建元数据"""
        base_metadata = super().from_dict(data)

        binary_metadata = cls(
            id=base_metadata.id,
            content_type=base_metadata.content_type,
            title=base_metadata.title,
            description=base_metadata.description,
            tags=base_metadata.tags,
            source=base_metadata.source,
            created_at=base_metadata.created_at,
            updated_at=base_metadata.updated_at,
            version=base_metadata.version,
            language=base_metadata.language,
            related_ids=base_metadata.related_ids,
            custom_metadata=base_metadata.custom_metadata,
            size=data.get("size"),
            hash_md5=data.get("hash_md5"),
            hash_sha256=data.get("hash_sha256"),
            file_type=data.get("file_type"),
            magic_signature=data.get("magic_signature"),
            mime_type=data.get("mime_type"),
            architecture=data.get("architecture"),
            entropy=data.get("entropy"),
            is_executable=data.get("is_executable", False),
        )

        return binary_metadata


@dataclass
class CodeMetadata(MetadataSchema):
    """代码内容元数据"""

    line_count: Optional[int] = None  # 行数
    function_count: Optional[int] = None  # 函数数量
    class_count: Optional[int] = None  # 类数量
    complexity: Optional[float] = None  # 代码复杂度
    language_version: Optional[str] = None  # 语言版本
    imports: List[str] = field(default_factory=list)  # 导入的模块
    dependencies: List[str] = field(default_factory=list)  # 依赖项
    functions: List[Dict[str, Any]] = field(default_factory=list)  # 函数定义列表
    classes: List[Dict[str, Any]] = field(default_factory=list)  # 类定义列表

    def to_dict(self) -> Dict[str, Any]:
        """将元数据转换为字典"""
        result = super().to_dict()

        if self.line_count is not None:
            result["line_count"] = self.line_count
        if self.function_count is not None:
            result["function_count"] = self.function_count
        if self.class_count is not None:
            result["class_count"] = self.class_count
        if self.complexity is not None:
            result["complexity"] = self.complexity
        if self.language_version:
            result["language_version"] = self.language_version
        if self.imports:
            result["imports"] = self.imports
        if self.dependencies:
            result["dependencies"] = self.dependencies
        if self.functions:
            result["functions"] = self.functions
        if self.classes:
            result["classes"] = self.classes

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CodeMetadata":
        """从字典创建元数据"""
        base_metadata = super().from_dict(data)

        code_metadata = cls(
            id=base_metadata.id,
            content_type=base_metadata.content_type,
            title=base_metadata.title,
            description=base_metadata.description,
            tags=base_metadata.tags,
            source=base_metadata.source,
            created_at=base_metadata.created_at,
            updated_at=base_metadata.updated_at,
            version=base_metadata.version,
            language=base_metadata.language,
            related_ids=base_metadata.related_ids,
            custom_metadata=base_metadata.custom_metadata,
            line_count=data.get("line_count"),
            function_count=data.get("function_count"),
            class_count=data.get("class_count"),
            complexity=data.get("complexity"),
            language_version=data.get("language_version"),
            imports=data.get("imports", []),
            dependencies=data.get("dependencies", []),
            functions=data.get("functions", []),
            classes=data.get("classes", []),
        )

        return code_metadata


@dataclass
class GraphMetadata(MetadataSchema):
    """图形内容元数据（流程图、调用图、控制流图等）"""

    node_count: Optional[int] = None  # 节点数量
    edge_count: Optional[int] = None  # 边数量
    graph_type: Optional[str] = None  # 图类型
    format: Optional[str] = None  # 图形格式（如SVG、DOT等）
    layout_algorithm: Optional[str] = None  # 布局算法
    nodes: List[Dict[str, Any]] = field(default_factory=list)  # 节点列表
    edges: List[Dict[str, Any]] = field(default_factory=list)  # 边列表

    def to_dict(self) -> Dict[str, Any]:
        """将元数据转换为字典"""
        result = super().to_dict()

        if self.node_count is not None:
            result["node_count"] = self.node_count
        if self.edge_count is not None:
            result["edge_count"] = self.edge_count
        if self.graph_type:
            result["graph_type"] = self.graph_type
        if self.format:
            result["format"] = self.format
        if self.layout_algorithm:
            result["layout_algorithm"] = self.layout_algorithm
        if self.nodes:
            result["nodes"] = self.nodes
        if self.edges:
            result["edges"] = self.edges

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GraphMetadata":
        """从字典创建元数据"""
        base_metadata = super().from_dict(data)

        graph_metadata = cls(
            id=base_metadata.id,
            content_type=base_metadata.content_type,
            title=base_metadata.title,
            description=base_metadata.description,
            tags=base_metadata.tags,
            source=base_metadata.source,
            created_at=base_metadata.created_at,
            updated_at=base_metadata.updated_at,
            version=base_metadata.version,
            language=base_metadata.language,
            related_ids=base_metadata.related_ids,
            custom_metadata=base_metadata.custom_metadata,
            node_count=data.get("node_count"),
            edge_count=data.get("edge_count"),
            graph_type=data.get("graph_type"),
            format=data.get("format"),
            layout_algorithm=data.get("layout_algorithm"),
            nodes=data.get("nodes", []),
            edges=data.get("edges", []),
        )

        return graph_metadata


@dataclass
class MixedContentMetadata(MetadataSchema):
    """混合内容元数据"""

    components: List[Dict[str, Any]] = field(default_factory=list)  # 组件列表
    layout: Optional[Dict[str, Any]] = None  # 布局信息
    primary_type: Optional[ContentType] = None  # 主要内容类型

    def to_dict(self) -> Dict[str, Any]:
        """将元数据转换为字典"""
        result = super().to_dict()

        if self.components:
            result["components"] = self.components
        if self.layout:
            result["layout"] = self.layout
        if self.primary_type:
            result["primary_type"] = self.primary_type.value

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MixedContentMetadata":
        """从字典创建元数据"""
        base_metadata = super().from_dict(data)

        primary_type = ContentType(data["primary_type"]) if "primary_type" in data else None

        mixed_metadata = cls(
            id=base_metadata.id,
            content_type=base_metadata.content_type,
            title=base_metadata.title,
            description=base_metadata.description,
            tags=base_metadata.tags,
            source=base_metadata.source,
            created_at=base_metadata.created_at,
            updated_at=base_metadata.updated_at,
            version=base_metadata.version,
            language=base_metadata.language,
            related_ids=base_metadata.related_ids,
            custom_metadata=base_metadata.custom_metadata,
            components=data.get("components", []),
            layout=data.get("layout"),
            primary_type=primary_type,
        )

        return mixed_metadata


# 工厂函数，根据内容类型创建适当的元数据对象
def create_metadata(content_type: ContentType, **kwargs: Any) -> MetadataSchema:
    """
    根据内容类型创建适当的元数据对象

    Args:
        content_type: 内容类型
        **kwargs: 其他元数据字段

    Returns:
        元数据对象
    """
    metadata_classes = {
        ContentType.TEXT: TextMetadata,
        ContentType.IMAGE: ImageMetadata,
        ContentType.AUDIO: AudioMetadata,
        ContentType.BINARY: BinaryMetadata,
        ContentType.CODE: CodeMetadata,
        ContentType.FLOWCHART: GraphMetadata,
        ContentType.CALLGRAPH: GraphMetadata,
        ContentType.CONTROL_FLOW: GraphMetadata,
        ContentType.MIXED: MixedContentMetadata,
    }

    if content_type not in metadata_classes:
        raise ValueError(f"未知的内容类型: {content_type}")

    metadata_class = metadata_classes[content_type]
    return metadata_class(content_type=content_type, **kwargs)
