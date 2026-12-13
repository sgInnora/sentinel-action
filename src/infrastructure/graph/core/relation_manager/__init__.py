"""
关系管理器包

提供知识图谱中关系的管理功能。
"""

from .batch_mixin import BatchMixin
from .crud_mixin import CrudMixin
from .manager import NEO4J_AVAILABLE, RelationManager
from .models import BatchOperation, BatchProcessingMode, RelationQuery, RelationStorage
from .query_mixin import QueryMixin


__all__ = [
    "RelationManager",
    "RelationQuery",
    "BatchOperation",
    "BatchProcessingMode",
    "RelationStorage",
    "CrudMixin",
    "QueryMixin",
    "BatchMixin",
]

__version__ = "0.3.8-beta"
