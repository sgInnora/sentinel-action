"""
知识图谱 API 模型定义
--------------------

定义 Knowledge Graph API 使用的 Pydantic 模型。
"""

from datetime import datetime
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional, Set, Union

from pydantic import BaseModel, Field, validator


class EntityTypeEnum(StrEnum):
    """实体类型枚举"""

    BINARY_FILE = "binary_file"
    FUNCTION = "function"
    VARIABLE = "variable"
    API = "api"
    VULNERABILITY = "vulnerability"
    CODE_PATTERN = "code_pattern"
    ALGORITHM = "algorithm"
    SECTION = "section"
    STRING = "string"
    STRUCTURE = "structure"
    CLASS = "class"
    METHOD = "method"
    PACKAGE = "package"
    LIBRARY = "library"
    SYSTEM_CALL = "system_call"


class RelationshipTypeEnum(StrEnum):
    """关系类型枚举"""

    CONTAINS = "contains"
    CALLS = "calls"
    IMPORTS = "imports"
    REFERENCES = "references"
    INHERITS_FROM = "inherits_from"
    DEPENDS_ON = "depends_on"
    HAS_VULNERABILITY = "has_vulnerability"
    IMPLEMENTS = "implements"
    USES = "uses"
    CONNECTS_TO = "connects_to"
    SIMILAR_TO = "similar_to"
    COMPILED_TO = "compiled_to"
    DEFINED_IN = "defined_in"
    ACCESSES = "accesses"
    MODIFIES = "modifies"


class EntityBase(BaseModel):
    """实体基础模型"""

    name: str
    entity_type: EntityTypeEnum
    properties: Dict[str, Any] = Field(default_factory=dict)

    class Config:
        use_enum_values = True


class EntityCreate(EntityBase):
    """创建实体模型"""

    pass


class EntityUpdate(BaseModel):
    """更新实体模型"""

    name: Optional[str] = None
    properties: Optional[Dict[str, Any]] = None


class Entity(EntityBase):
    """实体模型"""

    id: str
    created_at: datetime
    updated_at: Optional[datetime] = None


class RelationshipBase(BaseModel):
    """关系基础模型"""

    source_id: str
    target_id: str
    relationship_type: RelationshipTypeEnum
    properties: Dict[str, Any] = Field(default_factory=dict)

    class Config:
        use_enum_values = True


class RelationshipCreate(RelationshipBase):
    """创建关系模型"""

    pass


class RelationshipUpdate(BaseModel):
    """更新关系模型"""

    properties: Optional[Dict[str, Any]] = None


class Relationship(RelationshipBase):
    """关系模型"""

    id: str
    created_at: datetime
    updated_at: Optional[datetime] = None


class QueryCondition(BaseModel):
    """查询条件模型"""

    conditions: Dict[str, Any]
    limit: int = 100


class PatternQueryItem(BaseModel):
    """模式查询项模型"""

    entity_type: Optional[str] = None
    relationship_type: Optional[str] = None
    properties: Optional[Dict[str, Any]] = None


class PatternQuery(BaseModel):
    """模式查询模型"""

    pattern: List[Dict[str, Any]]
    limit: int = 100


class CypherQuery(BaseModel):
    """Cypher查询模型"""

    query: str
    params: Dict[str, Any] = Field(default_factory=dict)


class CypherLikeQuery(BaseModel):
    """类Cypher查询模型"""

    query: str


class EntityNeighborhood(BaseModel):
    """实体邻域查询模型"""

    entity_id: str
    depth: int = 1
    rel_types: Optional[List[str]] = None


class PathQuery(BaseModel):
    """路径查询模型"""

    source_id: str
    target_id: str
    max_depth: int = 3


class BinaryAnalysisData(BaseModel):
    """二进制分析数据模型"""

    analysis_result: Dict[str, Any]


class VulnerabilityReportData(BaseModel):
    """漏洞报告数据模型"""

    report_data: Dict[str, Any]


class BatchIntegrationItem(BaseModel):
    """批量集成项模型"""

    type: str
    data: Dict[str, Any]


class BatchIntegration(BaseModel):
    """批量集成模型"""

    items: List[BatchIntegrationItem]


class GraphSaveLoad(BaseModel):
    """图谱保存/加载模型"""

    filepath: Optional[str] = None


class SuccessResponse(BaseModel):
    """成功响应模型"""

    success: bool
    message: str


class ErrorResponse(BaseModel):
    """错误响应模型"""

    success: bool = False
    error: str


class EntityResponse(BaseModel):
    """实体响应模型"""

    success: bool
    entity: Entity


class EntitiesResponse(BaseModel):
    """实体列表响应模型"""

    entities: List[Entity]
    count: int


class RelationshipResponse(BaseModel):
    """关系响应模型"""

    success: bool
    relationship: Relationship


class RelationshipsResponse(BaseModel):
    """关系列表响应模型"""

    relationships: List[Relationship]
    count: int


class IntegrationResponse(BaseModel):
    """集成响应模型"""

    success: bool
    entities_count: int
    relationships_count: int


class VisualizationFormat(StrEnum):
    """可视化格式枚举"""

    HTML = "html"
    D3 = "d3"
    CYTOSCAPE = "cytoscape"
    GRAPHML = "graphml"
    REACT = "react"


class VisualizationQuery(BaseModel):
    """可视化查询模型"""

    format: VisualizationFormat = VisualizationFormat.HTML
    include_properties: bool = True

    class Config:
        use_enum_values = True


class ClusterVisualization(BaseModel):
    """聚类可视化模型"""

    clusters: Dict[str, int]
