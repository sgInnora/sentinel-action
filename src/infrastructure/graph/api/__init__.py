"""
知识图谱API模块初始化

提供知识图谱的RESTful API和查询接口，支持实体、关系和推理操作，以及可视化功能。
"""

from typing import Any, Dict, List


# 版本信息
__version__ = "0.3.8-beta"

# 导出API
from .query_api import (
    APIError,
    APIResponse,
    EntityQueryAPI,
    InferenceQueryAPI,
    KnowledgeGraphAPI,
    RelationQueryAPI,
)
from .visualization import (
    EdgeStyle,
    GraphLayoutAlgorithm,
    GraphTheme,
    KnowledgeGraphVisualization,
    NodeStyle,
    VisualizationConfig,
    create_visualization,
)
