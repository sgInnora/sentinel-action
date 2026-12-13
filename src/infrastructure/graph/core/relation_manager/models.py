"""
数据模型和配置类

包含关系查询条件、批量操作元数据、处理模式和存储类型等数据类。
"""

import time
import traceback
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum, StrEnum
from typing import Any, Dict, List, Optional


@dataclass
class RelationQuery:
    """关系查询条件"""

    source_id: Optional[str] = None  # 源实体ID
    target_id: Optional[str] = None  # 目标实体ID
    relation_types: Optional[List[Any]] = None  # 关系类型列表
    min_confidence: Optional[float] = None  # 最小置信度
    max_confidence: Optional[float] = None  # 最大置信度
    min_weight: Optional[float] = None  # 最小权重
    max_weight: Optional[float] = None  # 最大权重
    directed: Optional[bool] = None  # 是否有向
    attribute_filters: Dict[str, Any] = field(default_factory=dict)  # 属性过滤条件
    provenance: Optional[str] = None  # 来源过滤
    created_after: Optional[str] = None  # 创建时间筛选（之后）
    created_before: Optional[str] = None  # 创建时间筛选（之前）
    updated_after: Optional[str] = None  # 更新时间筛选（之后）
    updated_before: Optional[str] = None  # 更新时间筛选（之前）
    limit: Optional[int] = None  # 结果限制数量
    offset: Optional[int] = None  # 结果偏移量
    order_by: Optional[str] = None  # 排序字段
    order_direction: Optional[str] = "asc"  # 排序方向（asc/desc）

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        result = {}

        if self.source_id is not None:
            result["source_id"] = self.source_id

        if self.target_id is not None:
            result["target_id"] = self.target_id

        if self.relation_types is not None:
            result["relation_types"] = [
                rt.value if hasattr(rt, "value") else rt for rt in self.relation_types
            ]

        if self.min_confidence is not None:
            result["min_confidence"] = self.min_confidence

        if self.max_confidence is not None:
            result["max_confidence"] = self.max_confidence

        if self.min_weight is not None:
            result["min_weight"] = self.min_weight

        if self.max_weight is not None:
            result["max_weight"] = self.max_weight

        if self.directed is not None:
            result["directed"] = self.directed

        if self.attribute_filters:
            result["attribute_filters"] = self.attribute_filters

        if self.provenance is not None:
            result["provenance"] = self.provenance

        if self.created_after is not None:
            result["created_after"] = self.created_after

        if self.created_before is not None:
            result["created_before"] = self.created_before

        if self.updated_after is not None:
            result["updated_after"] = self.updated_after

        if self.updated_before is not None:
            result["updated_before"] = self.updated_before

        if self.limit is not None:
            result["limit"] = self.limit

        if self.offset is not None:
            result["offset"] = self.offset

        if self.order_by is not None:
            result["order_by"] = self.order_by

        if self.order_direction is not None:
            result["order_direction"] = self.order_direction

        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RelationQuery":
        """从字典创建查询条件"""
        # 处理特殊字段（关系类型）
        if "relation_types" in data and data["relation_types"]:
            relation_types = []
            for rt in data["relation_types"]:
                if isinstance(rt, str):
                    try:
                        # 尝试从RelationType导入
                        from ..relation_model import RelationType

                        relation_types.append(RelationType(rt))
                    except (ValueError, ImportError):
                        relation_types.append(rt)
                else:
                    relation_types.append(rt)
            data["relation_types"] = relation_types

        return cls(**data)


@dataclass
class BatchOperation:
    """批量操作元数据"""

    operation_type: str  # 操作类型（添加/更新/删除）
    start_time: float = field(default_factory=time.time)  # 开始时间
    total_items: int = 0  # 总项目数
    processed_items: int = 0  # 已处理项目数
    succeeded_items: int = 0  # 成功处理项目数
    failed_items: int = 0  # 失败项目数
    batch_id: str = field(default_factory=lambda: str(uuid.uuid4()))  # 批次ID
    errors: List[Dict[str, Any]] = field(default_factory=list)  # 错误列表

    def mark_success(self, count: int = 1) -> None:
        """标记成功处理数量"""
        self.processed_items += count
        self.succeeded_items += count

    def mark_failure(self, item_id: str, error: Exception) -> None:
        """标记失败项目"""
        self.processed_items += 1
        self.failed_items += 1
        self.errors.append(
            {"item_id": item_id, "error": str(error), "traceback": traceback.format_exc()}
        )

    def get_progress(self) -> float:
        """获取进度百分比"""
        if self.total_items == 0:
            return 100.0
        return (self.processed_items / self.total_items) * 100.0

    def get_elapsed_time(self) -> float:
        """获取已消耗时间（秒）"""
        return time.time() - self.start_time

    def get_summary(self) -> Dict[str, Any]:
        """获取操作摘要"""
        return {
            "batch_id": self.batch_id,
            "operation_type": self.operation_type,
            "total_items": self.total_items,
            "processed_items": self.processed_items,
            "succeeded_items": self.succeeded_items,
            "failed_items": self.failed_items,
            "progress": self.get_progress(),
            "elapsed_time": self.get_elapsed_time(),
            "errors_count": len(self.errors),
            "first_errors": self.errors[:5] if self.errors else [],
        }


class BatchProcessingMode(StrEnum):
    """批量处理模式"""

    SERIAL = "serial"  # 串行处理
    PARALLEL = "parallel"  # 并行处理
    CHUNKED = "chunked"  # 分块处理


class RelationStorage(Enum):
    """关系存储类型"""

    MEMORY = "memory"  # 内存存储
    JSON = "json"  # JSON文件存储
    GRAPH_DB = "graph_db"  # 图数据库存储
