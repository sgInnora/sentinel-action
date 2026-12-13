"""
Binary Vectorization Data Models
-----------------------------

Data models for binary feature vectorization.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Type, TypeVar, Union


class FeatureType(Enum):
    """
    Binary feature type enumeration.

    Defines the different types of features that can be extracted from a binary.
    """

    STRING = "string"  # 字符串特征
    FUNCTION = "function"  # 函数特征
    IMPORT = "import"  # 导入依赖特征
    EXPORT = "export"  # 导出符号特征
    SECTION = "section"  # 区段特征
    HEADER = "header"  # 头部特征
    OPCODE = "opcode"  # 操作码特征
    OPCODE_SEQUENCE = "opcode_sequence"  # 操作码序列特征
    API_CALL = "api_call"  # API调用特征
    RESOURCE = "resource"  # 资源特征
    META = "meta"  # 元数据特征
    CERTIFICATE = "certificate"  # 证书特征
    PERMISSION = "permission"  # 权限特征（主要用于APK）
    HASH = "hash"  # 哈希特征
    BEHAVIOR = "behavior"  # 行为特征
    VULNERABILITY = "vulnerability"  # 漏洞特征


# 类型变量，用于泛型定义
T = TypeVar("T")


@dataclass
class BinaryFeature:
    """A feature extracted from a binary file"""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    """Unique identifier for the feature"""

    name: str = ""
    """Name or description of the feature"""

    feature_type: Union[str, FeatureType] = ""
    """Type of feature (e.g., 'string', 'function', 'opcode_sequence')"""

    value: Any = None
    """The feature value"""

    offset: Optional[int] = None
    """Offset in the binary file where the feature was found"""

    size: Optional[int] = None
    """Size in bytes of the feature"""

    address: Optional[str] = None
    """Memory address of the feature (for binary analysis)"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """Additional metadata about the feature"""

    def __post_init__(self) -> None:
        """Post-initialization processing"""
        # Convert FeatureType enum to string value if needed
        if isinstance(self.feature_type, FeatureType):
            self.feature_type = self.feature_type.value

    @classmethod
    def create(
        cls,
        name: str,
        feature_type: Union[str, FeatureType],
        value: Any,
        offset: Optional[int] = None,
        size: Optional[int] = None,
        address: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> "BinaryFeature":
        """
        Create a new binary feature

        Args:
            name: Feature name or description
            feature_type: Type of feature
            value: Feature value
            offset: Offset in the binary
            size: Feature size
            address: Memory address
            metadata: Additional metadata

        Returns:
            New BinaryFeature instance
        """
        return cls(
            id=str(uuid.uuid4()),
            name=name,
            feature_type=feature_type,
            value=value,
            offset=offset,
            size=size,
            address=address,
            metadata=metadata or {},
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for storage"""
        result = {
            "id": self.id,
            "name": self.name,
            "feature_type": self.feature_type,
            "value": self.value,
        }

        if self.offset is not None:
            result["offset"] = self.offset

        if self.size is not None:
            result["size"] = self.size

        if self.address is not None:
            result["address"] = self.address

        if self.metadata:
            result["metadata"] = self.metadata

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BinaryFeature":
        """Create from dictionary"""
        return cls(
            id=data["id"],
            name=data["name"],
            feature_type=data["feature_type"],
            value=data["value"],
            offset=data.get("offset"),
            size=data.get("size"),
            address=data.get("address"),
            metadata=data.get("metadata", {}),
        )


@dataclass
class BinaryFeatureSet:
    """A set of features extracted from a binary file"""

    id: str
    """Unique identifier for the feature set"""

    binary_path: str
    """Path to the binary file"""

    file_type: str
    """Type of binary file (e.g., 'elf', 'pe', 'apk')"""

    features: List[BinaryFeature] = field(default_factory=list)
    """Extracted features"""

    feature_vectors: Dict[str, Any] = field(default_factory=dict)
    """Vectorized features, keyed by feature ID"""

    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    """Creation timestamp"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """Additional metadata"""

    vectorization_method = None
    """Vectorization method used"""

    @classmethod
    def create(
        cls, binary_path: str, file_type: str, metadata: Optional[Dict[str, Any]] = None
    ) -> "BinaryFeatureSet":
        """
        Create a new binary feature set

        Args:
            binary_path: Path to the binary file
            file_type: Type of binary file
            metadata: Optional metadata

        Returns:
            New BinaryFeatureSet instance
        """
        return cls(
            id=str(uuid.uuid4()),
            binary_path=binary_path,
            file_type=file_type,
            metadata=metadata or {},
        )

    def add_feature(self, feature: BinaryFeature) -> None:
        """
        Add a feature to the set

        Args:
            feature: Feature to add
        """
        self.features.append(feature)

    def add_feature_vector(self, feature_id: str, vector: Any) -> None:
        """
        Add a feature vector to the set

        Args:
            feature_id: ID of the feature
            vector: Feature vector object
        """
        self.feature_vectors[feature_id] = vector

    def get_feature_by_id(self, feature_id: str) -> Optional[BinaryFeature]:
        """
        Get a feature by ID

        Args:
            feature_id: Feature ID

        Returns:
            Feature if found, None otherwise
        """
        for feature in self.features:
            if feature.id == feature_id:
                return feature
        return None

    def get_features_by_type(self, feature_type: str) -> List[BinaryFeature]:
        """
        Get features by type

        Args:
            feature_type: Feature type

        Returns:
            List of matching features
        """
        return [feature for feature in self.features if feature.feature_type == feature_type]

    def get_feature_types(self) -> Set[str]:
        """
        Get all feature types in the set

        Returns:
            Set of feature types
        """
        return {feature.feature_type for feature in self.features}

    def __getitem__(self, key: Any) -> Any:
        """Support array-like access to the feature vectors"""
        if isinstance(key, int):
            # Get the feature vector by index
            if key >= len(self.feature_vectors):
                raise KeyError(key)
            return list(self.feature_vectors.values())[key]
        # Get the feature vector by feature ID
        return self.feature_vectors[key]
